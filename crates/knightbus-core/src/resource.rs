use crate::{Error, Result};
use std::sync::{Arc, Mutex};

/// Aggregate live storage and native request limits, shared across sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Charged allocation capacity, including queued completions and scratch.
    pub bytes: usize,
    /// Prepared or submitted native requests, released only on retirement.
    pub requests: usize,
}
/// Current usage; returning a completion does not release its byte charge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Live charged bytes (excludes allocator overhead).
    pub bytes: usize,
    /// Prepared or unretired native operations.
    pub requests: usize,
}
#[derive(Debug)]
struct State {
    limits: ResourceLimits,
    usage: Usage,
    waiters: Vec<std::task::Waker>,
    parent: Option<Budget>,
    member: Option<usize>,
    shares: std::collections::BTreeMap<usize, Usage>,
}
// Half the aggregate limit is divided equally; the rest can be borrowed by
// active peers. Existing operations are never revoked when another peer joins.
const GUARANTEED_SHARE_DIVISOR: usize = 2;
/// Shared admission authority. Cloning shares limits, never creates new credits.
#[derive(Clone, Debug)]
pub struct Budget(Arc<Mutex<State>>);
impl Budget {
    /// Reserve byte credits for externally allocated backend metadata. Reserve
    /// before allocation and keep the guard until that storage actually retires.
    /// The caller must include capacity and overlapping replacement allocations.
    pub fn reserve_memory(&self, bytes: usize) -> Result<MemoryReservation> {
        self.reserve(bytes, 0).map(MemoryReservation)
    }
    /// Construct a budget. Zero limits intentionally disable data admission.
    pub fn new(limits: ResourceLimits) -> Self {
        Self(Arc::new(Mutex::new(State {
            limits,
            usage: Usage::default(),
            waiters: Vec::new(),
            parent: None,
            member: None,
            shares: Default::default(),
        })))
    }
    /// Add an independent admission limit while retaining the aggregate limit.
    pub fn sub_budget(&self, limits: ResourceLimits) -> Self {
        Self(Arc::new(Mutex::new(State {
            limits,
            usage: Usage::default(),
            waiters: Vec::new(),
            parent: Some(self.clone()),
            member: None,
            shares: Default::default(),
        })))
    }
    /// Add a per-peer ceiling with an equal reserved share and a shared remainder.
    /// Admission protects other registered peers' unused shares. A new peer may
    /// need to wait for existing operations to retire; credits are never revoked.
    /// Drop the last child owner to return its unused share to the pool.
    pub fn fair_sub_budget(&self, limits: ResourceLimits) -> Self {
        let child = self.sub_budget(limits);
        let member = Arc::as_ptr(&child.0) as usize;
        self.0
            .lock()
            .expect("budget lock")
            .shares
            .insert(member, Usage::default());
        child.0.lock().expect("budget lock").member = Some(member);
        child
    }
    /// Inspect charged live storage and native operations.
    pub fn usage(&self) -> Usage {
        self.0.lock().expect("budget lock").usage
    }
    /// Register a one-shot notification when storage or request credit is returned.
    /// Duplicate registrations for the same worker are coalesced.
    pub fn notify_available(&self, waker: std::task::Waker) {
        let mut state = self.0.lock().expect("budget lock");
        if let Some(parent) = &state.parent {
            parent.notify_available(waker.clone());
        }
        if !state.waiters.iter().any(|w| w.will_wake(&waker)) {
            state.waiters.push(waker);
        }
    }
    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
            || self
                .0
                .lock()
                .expect("budget lock")
                .parent
                .as_ref()
                .is_some_and(|p| p.same(other))
    }
    pub(crate) fn reserve(&self, bytes: usize, requests: usize) -> Result<Credit> {
        self.reserve_for(bytes, requests, None)
    }
    fn reserve_for(&self, bytes: usize, requests: usize, member: Option<usize>) -> Result<Credit> {
        let mut s = self.0.lock().expect("budget lock");
        let b = s.usage.bytes.checked_add(bytes).ok_or(Error::Exhausted)?;
        let r = s
            .usage
            .requests
            .checked_add(requests)
            .ok_or(Error::Exhausted)?;
        if b > s.limits.bytes || r > s.limits.requests {
            return Err(Error::Exhausted);
        }
        if let Some(member) = member {
            let count = s.shares.len();
            let guaranteed = Usage {
                bytes: s.limits.bytes / count / GUARANTEED_SHARE_DIVISOR,
                requests: s.limits.requests / count / GUARANTEED_SHARE_DIVISOR,
            };
            let reserved = s.shares.iter().filter(|(id, _)| **id != member).fold(
                Usage::default(),
                |mut total, (_, usage)| {
                    total.bytes += guaranteed.bytes.saturating_sub(usage.bytes);
                    total.requests += guaranteed.requests.saturating_sub(usage.requests);
                    total
                },
            );
            // A new member can lower an allowance below existing usage. Only
            // gate growth of that resource so outstanding work can still retire.
            if (bytes != 0 && b > s.limits.bytes.saturating_sub(reserved.bytes))
                || (requests != 0 && r > s.limits.requests.saturating_sub(reserved.requests))
            {
                return Err(Error::Exhausted);
            }
        }
        if let Some(parent) = &s.parent {
            let mut credit = parent.reserve_for(bytes, requests, s.member)?;
            // The child now owns this matching parent charge.
            credit.bytes = 0;
            credit.requests = 0;
        }
        s.usage = Usage {
            bytes: b,
            requests: r,
        };
        if let Some(member) = member {
            let usage = s.shares.get_mut(&member).expect("registered budget");
            usage.bytes += bytes;
            usage.requests += requests;
        }
        Ok(Credit {
            budget: self.clone(),
            bytes,
            requests,
        })
    }
    /// Allocate initialized scratch/transport storage after aggregate admission.
    /// Keep this owner alive until all native or transport access has retired.
    pub fn buffer(&self, length: usize) -> Result<Buffer> {
        let mut credit = self.reserve(length, 0)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| Error::Exhausted)?;
        // Account for allocator-reported spare capacity before exposing storage.
        credit.grow(bytes.capacity() - length)?;
        bytes.resize(length, 0);
        Ok(Buffer {
            bytes,
            _credit: credit,
        })
    }
}

/// RAII credits for backend-owned metadata or native storage. Dropping the guard
/// asserts the corresponding allocation can no longer be used by callbacks.
#[derive(Debug)]
pub struct MemoryReservation(Credit);
impl MemoryReservation {
    /// Bytes charged to the shared budget.
    pub fn bytes(&self) -> usize {
        self.0.bytes
    }
}
#[derive(Debug)]
pub(crate) struct Credit {
    pub(crate) budget: Budget,
    bytes: usize,
    requests: usize,
}
impl Credit {
    pub(crate) fn grow(&mut self, bytes: usize) -> Result<()> {
        let mut extra = self.budget.reserve(bytes, 0)?;
        self.bytes += bytes;
        extra.bytes = 0;
        Ok(())
    }
    pub(crate) fn keep_bytes(&mut self, bytes: usize) -> Result<()> {
        if bytes > self.bytes {
            return self.grow(bytes - self.bytes);
        }
        let released = self.bytes - bytes;
        self.bytes = bytes;
        self.budget.release(released, 0);
        Ok(())
    }
    pub(crate) fn buffer(&mut self, length: usize) -> Result<Buffer> {
        if length > self.bytes {
            return Err(Error::Exhausted);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| Error::Exhausted)?;
        if bytes.capacity() > self.bytes {
            self.grow(bytes.capacity() - self.bytes)?;
        }
        let credit = self.split(bytes.capacity());
        bytes.resize(length, 0);
        Ok(Buffer {
            bytes,
            _credit: credit,
        })
    }
    pub(crate) fn retire(&mut self) {
        let requests = std::mem::take(&mut self.requests);
        self.budget.release(0, requests);
    }
}
impl Drop for Credit {
    fn drop(&mut self) {
        self.budget.release(self.bytes, self.requests);
    }
}
impl Budget {
    fn release(&self, bytes: usize, requests: usize) {
        self.release_for(bytes, requests, None);
    }
    fn release_for(&self, bytes: usize, requests: usize, member: Option<usize>) {
        if bytes == 0 && requests == 0 {
            return;
        }
        let mut state = self.0.lock().expect("budget lock");
        state.usage.bytes -= bytes;
        state.usage.requests -= requests;
        if let Some(member) = member {
            let usage = state.shares.get_mut(&member).expect("registered budget");
            usage.bytes -= bytes;
            usage.requests -= requests;
        }
        let waiters = std::mem::take(&mut state.waiters);
        let parent = state.parent.clone();
        let parent_member = state.member;
        drop(state);
        if let Some(parent) = parent {
            parent.release_for(bytes, requests, parent_member);
        }
        for waker in waiters {
            waker.wake();
        }
    }
    /// Withdraw an availability notification after successful admission or shutdown.
    pub fn cancel_notification(&self, waker: &std::task::Waker) {
        let mut state = self.0.lock().expect("budget lock");
        state.waiters.retain(|w| !w.will_wake(waker));
        if let Some(parent) = &state.parent {
            parent.cancel_notification(waker);
        }
    }
}
impl Drop for State {
    fn drop(&mut self) {
        if let (Some(parent), Some(member)) = (&self.parent, self.member) {
            let waiters = {
                let mut state = parent.0.lock().expect("budget lock");
                state.shares.remove(&member);
                std::mem::take(&mut state.waiters)
            };
            for waker in waiters {
                waker.wake();
            }
        }
    }
}
/// Owned, non-cloneable buffer with capacity credits. Fields cannot be resized.
#[derive(Debug)]
pub struct Buffer {
    bytes: Vec<u8>,
    _credit: Credit,
}
impl Buffer {
    pub(crate) fn budget_matches(&self, budget: &Budget) -> bool {
        self._credit.budget.same(budget)
    }
    /// Initialized bytes; never expose uninitialized allocation capacity.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
    /// Mutable initialized storage, available only through exclusive ownership.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
    /// Actual reserved capacity charged to the aggregate budget.
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }
}

impl Budget {
    /// Start an incremental wire decoder backed by this aggregate byte budget.
    /// Input slices remain the transport's separately charged storage.
    pub fn decoder(
        &self,
        context: crate::usbip::Context,
        limits: crate::usbip::Limits,
    ) -> Result<IncomingDecoder> {
        Ok(IncomingDecoder {
            decoder: crate::usbip::Decoder::new(context, limits),
            credit: Some(self.reserve(std::mem::size_of::<IncomingDecoder>(), 0)?),
        })
    }
    /// Encode to an owned, charged transport buffer. The source message's storage
    /// remains separately charged until its owner is released.
    pub fn encode<'a>(
        &self,
        message: impl Into<crate::usbip::Frame<'a>>,
        limits: crate::usbip::Limits,
    ) -> std::result::Result<Buffer, crate::usbip::Error> {
        let mut credit = self
            .reserve(0, 0)
            .map_err(|_| crate::usbip::Error::Limit("aggregate bytes"))?;
        let bytes = crate::usbip::encode(message, limits, &mut |n| admit(&mut credit, n))?;
        Ok(Buffer {
            bytes,
            _credit: credit,
        })
    }
}
fn admit(credit: &mut Credit, bytes: usize) -> std::result::Result<(), crate::usbip::Error> {
    credit
        .grow(bytes)
        .map_err(|_| crate::usbip::Error::Limit("aggregate bytes"))
}
impl Credit {
    // Move a portion of an existing charge with its storage; never return credits
    // to the shared budget between decoder output and native ownership.
    fn split(&mut self, bytes: usize) -> Self {
        assert!(bytes <= self.bytes);
        self.bytes -= bytes;
        Self {
            budget: self.budget.clone(),
            bytes,
            requests: 0,
        }
    }
}
/// Single-frame decoder retaining all allocation charges through errors and EOF.
/// Charges conservatively include temporary/reallocation storage until the decoded
/// owner is consumed or dropped. Drop this object after a fatal decoding error.
pub struct IncomingDecoder {
    decoder: crate::usbip::Decoder,
    credit: Option<Credit>,
}
impl IncomingDecoder {
    /// Whether direct reads can fill a validated transfer body.
    pub fn has_transfer_body(&self) -> bool {
        self.decoder.has_transfer_body()
    }
    /// Fill the decoder directly from a bounded read without an intermediate
    /// payload buffer. WouldBlock/Interrupted leave decoder and credits intact.
    pub fn read_with(
        &mut self,
        maximum: usize,
        read: impl FnOnce(&mut [u8]) -> std::io::Result<usize>,
    ) -> std::io::Result<(usize, Option<DecodedMessage>)> {
        let credit = self.credit.as_mut().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                crate::usbip::Error::Poisoned,
            )
        })?;
        let (used, message) = self
            .decoder
            .read_with(maximum, &mut |n| admit(credit, n), read)?;
        Ok((
            used,
            message.map(|message| DecodedMessage {
                message,
                credit: self.credit.take().unwrap(),
            }),
        ))
    }
    /// Consume one frame prefix with pre-allocation admission. Returns the number
    /// of consumed bytes and an owner carrying the decoded message's byte credits.
    pub fn push(
        &mut self,
        input: &[u8],
    ) -> std::result::Result<(usize, Option<DecodedMessage>), crate::usbip::Error> {
        let credit = self.credit.as_mut().ok_or(crate::usbip::Error::Poisoned)?;
        let (used, message) = self.decoder.push(input, &mut |n| admit(credit, n))?;
        Ok((
            used,
            message.map(|message| DecodedMessage {
                message,
                credit: self.credit.take().unwrap(),
            }),
        ))
    }
    /// Declare EOF; rejects truncated or poisoned frames.
    pub fn finish(&self) -> std::result::Result<(), crate::usbip::Error> {
        self.decoder.finish()
    }
}
/// Decoded wire message whose allocation credits cannot be detached from storage.
/// Field order ensures message storage is dropped before its charge.
pub struct DecodedMessage {
    message: crate::usbip::Message,
    credit: Credit,
}
impl DecodedMessage {
    /// Inspect validated wire fields without extracting uncharged storage.
    pub fn message(&self) -> &crate::usbip::Message {
        &self.message
    }
    /// Convert a SUBMIT into native ownership, moving OUT payload storage without
    /// copying. IN requests allocate their native receive buffer under admission.
    /// ISO metadata copies are admitted while the original decoded arrays remain
    /// charged. Unsupported message kinds are rejected and released.
    pub fn into_transfer(self) -> Result<crate::Transfer> {
        let Self {
            message,
            mut credit,
        } = self;
        let submit = match message {
            crate::usbip::Message::Submit(submit) => submit,
            other => {
                drop(other);
                return Err(Error::Invalid);
            }
        };
        let (header, data, layout) = submit.into_parts();
        let budget = credit.budget.clone();
        if header.direction == crate::usbip::Direction::Out {
            let charge = credit.split(data.capacity());
            let buffer = Buffer {
                bytes: data,
                _credit: charge,
            };
            crate::Transfer::from_buffer(&budget, header, &layout, buffer)
        } else {
            crate::Transfer::new(&budget, header, &layout)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn peer_join_does_not_block_reply_bytes_or_unchanged_resource_usage() {
        let limits = ResourceLimits {
            bytes: 4096,
            requests: 64,
        };
        let root = Budget::new(limits);
        let first = root.fair_sub_budget(limits);
        let busy = first.reserve(0, 62).unwrap();
        let second = root.fair_sub_budget(limits);
        let reply = first.buffer(128).unwrap();
        assert!(first.reserve(0, 1).is_err());
        drop((busy, reply, second));
        let busy = first.reserve(4000, 0).unwrap();
        let second = root.fair_sub_budget(limits);
        let request = first.reserve(0, 1).unwrap();
        let unchanged = first.reserve(0, 0).unwrap();
        assert!(first.reserve(1, 0).is_err());
        drop((busy, request, unchanged, second));
        assert_eq!(root.usage(), Usage::default());
    }
    #[test]
    fn fair_children_reserve_equal_shares_and_borrow_only_the_remainder() {
        let limits = ResourceLimits {
            bytes: 120,
            requests: 12,
        };
        let root = Budget::new(limits);
        let first = root.fair_sub_budget(limits);
        let second = root.fair_sub_budget(limits);
        let third = root.fair_sub_budget(limits);
        // Each peer owns 20 bytes / 2 requests; 60 bytes / 6 requests are shared.
        let busy = first.reserve(80, 8).unwrap();
        assert!(first.reserve(1, 0).is_err());
        assert!(first.reserve(0, 1).is_err());
        let b = second.reserve(20, 2).unwrap();
        let c = third.reserve(20, 2).unwrap();
        assert_eq!(
            root.usage(),
            Usage {
                bytes: 120,
                requests: 12
            }
        );
        drop((busy, b, c));
        assert_eq!(root.usage(), Usage::default());
        drop((second, third));
        let full = first.reserve(120, 12).unwrap();
        drop(full);
        assert_eq!(root.usage(), Usage::default());
    }

    #[test]
    fn late_peer_registration_never_revokes_live_storage() {
        let limits = ResourceLimits {
            bytes: 100,
            requests: 10,
        };
        let root = Budget::new(limits);
        let first = root.fair_sub_budget(limits);
        let busy = first.reserve(100, 10).unwrap();
        let second = root.fair_sub_budget(limits);
        assert!(second.reserve(1, 1).is_err());
        assert_eq!(
            root.usage(),
            Usage {
                bytes: 100,
                requests: 10
            }
        );
        drop(busy);
        let busy = first.reserve(75, 7).unwrap();
        assert!(first.reserve(1, 0).is_err());
        let other = second.reserve(25, 3).unwrap();
        drop((busy, other));
        assert_eq!(root.usage(), Usage::default());
    }
    #[test]
    fn child_limits_and_parent_limits_are_both_enforced_and_refunded() {
        let root = Budget::new(ResourceLimits {
            bytes: 100,
            requests: 4,
        });
        let first = root.sub_budget(ResourceLimits {
            bytes: 60,
            requests: 2,
        });
        let second = root.sub_budget(ResourceLimits {
            bytes: 60,
            requests: 2,
        });
        let a = first.reserve(60, 2).unwrap();
        assert!(first.reserve(1, 0).is_err());
        assert!(first.reserve(0, 1).is_err());
        let b = second.reserve(40, 2).unwrap();
        assert!(second.reserve(1, 0).is_err());
        assert_eq!(
            root.usage(),
            Usage {
                bytes: 100,
                requests: 4
            }
        );
        drop(a);
        drop(b);
        assert_eq!(root.usage(), Usage::default());
        assert!(first.same(&root));
        assert!(!first.same(&second));
    }
}
