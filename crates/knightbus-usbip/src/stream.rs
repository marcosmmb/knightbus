use crate::codec::{FrameCursor, decode_owned_transfer, frame_len, reserve_capacity};
use crate::*;
use std::io::{self, Read, Write};

/// Bounded incremental decoder for a single frame. Returns unconsumed coalesced
/// bytes to its caller by count. Construct a fresh decoder for the next frame,
/// choosing the next phase/request context explicitly. Fatal errors poison it.
#[derive(Debug)]
pub struct Decoder {
    context: Context,
    limits: Limits,
    bytes: Vec<u8>,
    transfer_header: Option<[u8; TRANSFER_HEADER_LEN]>,
    needed: usize,
    received: usize,
    framing: FrameCursor,
    done: bool,
    poisoned: bool,
}
impl Decoder {
    /// Create an empty decoder. No allocation occurs until input arrives.
    pub fn new(context: Context, limits: Limits) -> Self {
        Self {
            context,
            limits,
            bytes: Vec::new(),
            transfer_header: None,
            needed: 0,
            received: 0,
            framing: FrameCursor::default(),
            done: false,
            poisoned: false,
        }
    }
    /// Incremental decoding with admission before any frame or parsing allocation.
    /// Use the same admission owner for the entire decoder. Its charges must cover
    /// both this decoder and returned messages.
    /// Failed admission poisons the decoder just like malformed input.
    pub fn push(
        &mut self,
        input: &[u8],
        admit: &mut dyn FnMut(usize) -> Result<(), Error>,
    ) -> Result<(usize, Option<Message>), Error> {
        if self.poisoned || self.done {
            return Err(Error::Poisoned);
        }
        match self.push_inner(input, admit) {
            Ok(result) => Ok(result),
            Err(e) => {
                self.poisoned = true;
                Err(e)
            }
        }
    }
    /// Read directly into the next validated framing stage, without a scratch
    /// copy or reading bytes belonging to the next frame. Performs at most one
    /// read of `maximum` bytes. WouldBlock and Interrupted preserve all progress.
    /// Returned bytes count only this read, not previously buffered frame bytes.
    pub fn read_with(
        &mut self,
        maximum: usize,
        admit: &mut dyn FnMut(usize) -> Result<(), Error>,
        read: impl FnOnce(&mut [u8]) -> io::Result<usize>,
    ) -> io::Result<(usize, Option<Message>)> {
        let (_, message) = self.push(&[], admit).map_err(io_error)?;
        if message.is_some() || maximum == 0 {
            return Ok((0, message));
        }
        let filled = self.bytes.len();
        let end = self.needed.min(filled.saturating_add(maximum));
        if let Err(error) = reserve_capacity(&mut self.bytes, self.needed, admit) {
            self.poisoned = true;
            return Err(io_error(error));
        }
        self.bytes.resize(end, 0);
        let result = read(&mut self.bytes[filled..]);
        let count = match result {
            Ok(count) if count <= end - filled => count,
            result => {
                self.bytes.truncate(filled);
                let error = result
                    .err()
                    .unwrap_or_else(|| io_error(Error::Invalid("read count")));
                if !matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) {
                    self.poisoned = true;
                }
                return Err(error);
            }
        };
        self.bytes.truncate(filled + count);
        self.received += count;
        if count == 0 {
            return Ok((0, None));
        }
        self.push(&[], admit)
            .map(|(_, message)| (count, message))
            .map_err(io_error)
    }
    fn push_inner(
        &mut self,
        input: &[u8],
        admit: &mut dyn FnMut(usize) -> Result<(), Error>,
    ) -> Result<(usize, Option<Message>), Error> {
        let mut used = 0;
        loop {
            if self.bytes.len() < self.needed {
                let n = (self.needed - self.bytes.len()).min(input.len() - used);
                if n == 0 {
                    return Ok((used, None));
                }
                reserve_capacity(&mut self.bytes, self.needed, admit)?;
                self.bytes.extend_from_slice(&input[used..used + n]);
                used += n;
                self.received += n;
                if self.bytes.len() < self.needed {
                    return Ok((used, None));
                }
            }
            if let Some(header) = self.transfer_header {
                let message = decode_owned_transfer(
                    &header,
                    &mut self.bytes,
                    self.context,
                    self.limits,
                    admit,
                )?;
                self.bytes = Vec::new();
                self.transfer_header = None;
                self.done = true;
                return Ok((used, Some(message)));
            }
            match frame_len(&self.bytes, self.context, self.limits, &mut self.framing) {
                Ok(n) => {
                    debug_assert_eq!(n, self.bytes.len());
                    let (message, _) = decode(&self.bytes, self.context, self.limits, admit)?;
                    self.done = true;
                    self.bytes = Vec::new();
                    return Ok((used, Some(message)));
                }
                Err(Error::Incomplete(n)) => {
                    if !self.context.management() && self.bytes.len() == TRANSFER_HEADER_LEN {
                        self.transfer_header = Some(self.bytes[..].try_into().unwrap());
                        self.bytes.clear();
                        self.needed = n - TRANSFER_HEADER_LEN;
                    } else {
                        self.needed = n;
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
    /// Bytes consumed even if the current push failed admission midway through input.
    pub fn received_len(&self) -> usize {
        self.received
    }
    /// Recover bounded framing metadata after a SUBMIT allocation failure.
    /// The caller must discard the unread body and preserve its ISO metadata.
    pub fn rejected_submit(&self) -> Option<(SubmitHeader, usize)> {
        if self.context != Context::Requests {
            return None;
        }
        let bytes = self
            .transfer_header
            .as_ref()
            .map_or(self.bytes.as_slice(), |header| header.as_slice());
        let (header, total) = crate::submit_header(bytes, self.limits).ok()?;
        Some((header, total))
    }
    /// Retry only pre-header admission. Malformed input is not recoverable;
    /// callers must establish that an allocation callback caused the failure.
    pub fn retry_header_admission(&mut self) -> bool {
        if self.context != Context::Requests
            || self.done
            || self.transfer_header.is_some()
            || self.bytes.len() >= TRANSFER_HEADER_LEN
        {
            return false;
        }
        self.poisoned = false;
        true
    }
    /// Already received transfer body bytes retained after a failed allocation.
    pub fn transfer_body(&self) -> &[u8] {
        if self.transfer_header.is_some() {
            &self.bytes
        } else {
            &[]
        }
    }
    /// Declare EOF. Empty input is a clean EOF; a partial frame is truncated.
    pub fn finish(&self) -> Result<(), Error> {
        if self.poisoned {
            Err(Error::Poisoned)
        } else if self.done || self.buffered_len() == 0 {
            Ok(())
        } else {
            Err(Error::Incomplete(self.needed + self.header_len()))
        }
    }
    /// Received frame bytes currently buffered, including any saved header.
    /// This is not allocated memory: use [`Self::allocated_capacity`] for the
    /// decoder's heap buffer capacity.
    pub fn buffered_len(&self) -> usize {
        self.bytes.len() + self.header_len()
    }
    /// Whether a transfer header has been validated and its body is being filled.
    pub fn has_transfer_body(&self) -> bool {
        self.transfer_header.is_some()
    }
    /// Current heap buffer capacity in bytes, including unused reserved space.
    /// Excludes the inline decoder/header, allocator overhead, temporary parsing
    /// allocations and returned messages. Completion releases or transfers the
    /// buffer; callers must account for returned message allocations separately.
    /// This reports an existing allocation, not a budget enforced before reserving.
    pub fn allocated_capacity(&self) -> usize {
        self.bytes.capacity()
    }
    fn header_len(&self) -> usize {
        if self.transfer_header.is_some() {
            TRANSFER_HEADER_LEN
        } else {
            0
        }
    }
}
fn io_error(error: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// Read one frame from any blocking byte reader, with no socket assumptions.
/// Returns `None` only for EOF before the first byte. Interrupted reads retry;
/// WouldBlock is propagated: use [`Decoder`] for nonblocking transports.
/// Reads directly into the frame buffer up to each validated framing boundary.
/// The caller owns deadlines and should discard this adapter on any error.
pub fn read_message(
    reader: &mut impl Read,
    context: Context,
    limits: Limits,
    admit: &mut dyn FnMut(usize) -> Result<(), Error>,
) -> io::Result<Option<Message>> {
    let mut decoder = Decoder::new(context, limits);
    loop {
        let (_, message) = decoder.push(&[], admit).map_err(io_error)?;
        if message.is_some() {
            return Ok(message);
        }
        let mut filled = decoder.bytes.len();
        reserve_capacity(&mut decoder.bytes, decoder.needed, admit).map_err(io_error)?;
        // Initialize once per framing stage, then fill the remaining slice on
        // short reads. No scratch copy or repeated zeroing of an unread tail.
        decoder.bytes.resize(decoder.needed, 0);
        while filled < decoder.needed {
            match reader.read(&mut decoder.bytes[filled..]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
                Ok(0) if filled == 0 && decoder.transfer_header.is_none() => return Ok(None),
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated USB/IP frame",
                    ));
                }
                Ok(n) => filled += n,
            }
        }
    }
}
/// Encode, then write all bytes, correctly retrying short/interrupted writes.
/// Does not flush. After an I/O error a prefix may have been written: close the
/// stream rather than retrying the whole message. Nonblocking callers should
/// use [`encode`] and track their own write offset.
pub fn write_message(
    writer: &mut impl Write,
    message: &Message,
    limits: Limits,
    admit: &mut dyn FnMut(usize) -> Result<(), Error>,
) -> io::Result<()> {
    writer.write_all(&encode(message, limits, admit).map_err(io_error)?)
}
