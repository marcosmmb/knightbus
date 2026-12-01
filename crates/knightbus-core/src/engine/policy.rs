use super::*;

impl<B: ExporterBackend, C: Clock> Engine<B, C> {
    fn remove_grant(&mut self, device: DeviceId, peer: PeerId) {
        if let Some(grant) = self.grants.remove(&(device, peer))
            && let Some((_, expires)) = grant.lease
        {
            self.grant_expiries.remove(&(expires, device, peer));
        }
    }
    pub(super) fn retain_grants(&mut self, mut keep: impl FnMut(DeviceId, PeerId) -> bool) {
        self.grants.retain(|&(device, peer), grant| {
            if keep(device, peer) {
                return true;
            }
            if let Some((_, expires)) = grant.lease {
                self.grant_expiries.remove(&(expires, device, peer));
            }
            false
        });
    }
    fn authorize(
        &mut self,
        caller: Caller,
        device: DeviceKey,
        peer: PeerId,
        allow: bool,
    ) -> Result<Reply> {
        if !caller.administrator {
            return Err(Error::Denied);
        }
        if !self.allowed(caller, device) {
            return Err(Error::NotFound);
        }
        if allow {
            if self.stopped {
                return Err(Error::State);
            }
            if self
                .grants
                .get(&(device.id, peer))
                .is_some_and(|g| g.lease.is_some())
            {
                return Err(Error::State);
            }
            let existing = self.grants.contains_key(&(device.id, peer));
            let device_grants = self
                .grants
                .keys()
                .filter(|(id, _)| *id == device.id)
                .count();
            if !existing
                && (self.grants.len() >= self.config.grants || device_grants >= MAX_DEVICE_GRANTS)
            {
                return Err(Error::Exhausted);
            }
            if let std::collections::btree_map::Entry::Vacant(entry) =
                self.grants.entry((device.id, peer))
            {
                let credit = self.budget.reserve(GRANT_STORAGE_BYTES, 0)?;
                entry.insert(Grant {
                    _credit: credit,
                    lease: None,
                });
            }
        } else {
            self.remove_grant(device.id, peer);
            let mut cursor = None;
            while let Some(id) = self.next_session(cursor) {
                cursor = Some(id);
                let view = &self.sessions[&id].view;
                if view.peer == peer && view.devices.contains(&device) {
                    self.drain(id, Error::Denied);
                }
            }
        }
        self.emit_inventory(device.id, Some(peer));
        Ok(Reply::Done)
    }
    fn lease_grant(
        &mut self,
        caller: Caller,
        device: DeviceKey,
        peer: PeerId,
        token: u64,
        ttl_ms: u64,
        renew: bool,
    ) -> Result<Reply> {
        if !caller.administrator {
            return Err(Error::Denied);
        }
        if token == 0 || ttl_ms == 0 || ttl_ms > MAX_GRANT_LEASE_MS {
            return Err(Error::Invalid);
        }
        if self.stopped {
            return Err(Error::State);
        }
        if !self.allowed(caller, device) {
            return Err(Error::NotFound);
        }
        let now = self.clock.now();
        let expires = now.checked_add(ttl_ms).ok_or(Error::Invalid)?;
        if renew {
            let grant = self
                .grants
                .get_mut(&(device.id, peer))
                .ok_or(Error::NotFound)?;
            let Some((owner, previous_expires)) = grant.lease else {
                return Err(Error::Denied);
            };
            if owner != token {
                return Err(Error::Denied);
            }
            if now >= previous_expires {
                return Err(Error::NotFound);
            }
            self.grant_expiries
                .remove(&(previous_expires, device.id, peer));
            grant.lease = Some((token, expires));
        } else {
            if self.grants.contains_key(&(device.id, peer)) {
                return Err(Error::State);
            }
            self.authorize(caller, device, peer, true)?;
            self.grants.get_mut(&(device.id, peer)).unwrap().lease = Some((token, expires));
        }
        self.grant_expiries.insert((expires, device.id, peer));
        self.schedule();
        Ok(Reply::Done)
    }
    fn release_grant(
        &mut self,
        caller: Caller,
        device: DeviceKey,
        peer: PeerId,
        token: u64,
    ) -> Result<Reply> {
        if !caller.administrator {
            return Err(Error::Denied);
        }
        if token == 0 {
            return Err(Error::Invalid);
        }
        if !self.allowed(caller, device) {
            return Err(Error::NotFound);
        }
        let Some(grant) = self.grants.get(&(device.id, peer)) else {
            return Ok(Reply::Done);
        };
        if grant.lease.is_none_or(|(owner, _)| owner != token) {
            return Err(Error::Denied);
        }
        self.authorize(caller, device, peer, false)
    }
    // No allocation on the tick path. Revocation uses the same drain path as an
    // explicit administrator denial, including native cleanup/quarantine.
    pub(super) fn expire_grants(&mut self, now: u64) {
        while let Some(&(expires, device, peer)) = self.grant_expiries.first() {
            if expires > now {
                break;
            }
            self.remove_grant(device, peer);
            let mut cursor = None;
            while let Some(id) = self.next_session(cursor) {
                cursor = Some(id);
                let view = &self.sessions[&id].view;
                if view.peer == peer && view.devices.iter().any(|key| key.id == device) {
                    self.drain(id, Error::Deadline);
                }
            }
            self.emit_inventory(device, Some(peer));
        }
    }
    fn subscribe(&mut self, caller: Caller) -> Result<Reply> {
        let reserved = caller.administrator
            && !self.admin_queues.is_empty()
            && !self
                .subscribers
                .values()
                .any(|s| s.reserved && s.caller.peer == caller.peer);
        if !reserved
            && self
                .subscribers
                .values()
                .filter(|s| !s.reserved && s.caller.peer == caller.peer)
                .count()
                >= self.config.subscriptions_per_peer
        {
            return Err(Error::Exhausted);
        }
        if !reserved
            && self.subscribers.values().filter(|s| !s.reserved).count()
                >= self.config.subscriptions - self.config.admin_subscriptions
        {
            return Err(Error::Exhausted);
        }
        let id = self.subscription.checked_add(1).ok_or(Error::Exhausted)?;
        let (events, credit) = if reserved {
            self.admin_queues.pop().unwrap()
        } else {
            Self::event_queue(&self.budget, self.config.events)?
        };
        self.subscription = id;
        self.subscribers.insert(
            id,
            Subscription {
                caller,
                waker: None,
                events,
                overflow: false,
                sequence: 0,
                reserved,
                _credit: credit,
            },
        );
        Ok(Reply::Subscription(id))
    }
    fn permissions(&self, caller: Caller, key: DeviceKey) -> Result<Reply> {
        if !caller.administrator {
            return Err(Error::Denied);
        }
        if !self.allowed(caller, key) {
            return Err(Error::NotFound);
        }
        Ok(Reply::Peers(
            self.grants
                .keys()
                .filter(|(id, _)| *id == key.id)
                .map(|(_, peer)| *peer)
                .collect(),
        ))
    }
    fn poll_event(&mut self, caller: Caller, id: u64) -> Result<Reply> {
        let sub = self
            .subscribers
            .get_mut(&id)
            .filter(|s| s.caller == caller)
            .ok_or(Error::Denied)?;
        let event = if sub.overflow {
            sub.overflow = false;
            Some(Event {
                sequence: sub.sequence,
                kind: EventKind::Resync,
                session: None,
            })
        } else {
            sub.events.pop_front()
        };
        // A bounded consumer batch must not leave queued events asleep.
        Self::wake_subscription(sub);
        Ok(Reply::Event(event))
    }
    pub(super) fn unsubscribe(&mut self, caller: Caller, id: u64) -> Result<Reply> {
        if !self
            .subscribers
            .get(&id)
            .is_some_and(|s| s.caller == caller)
        {
            return Err(Error::Denied);
        }
        let mut sub = self.subscribers.remove(&id).unwrap();
        if sub.reserved {
            sub.events.clear();
            self.admin_queues.push((sub.events, sub._credit));
        }
        Ok(Reply::Done)
    }
}

impl<B: ExporterBackend, C: Clock> ControlTarget for Engine<B, C> {
    fn now(&self) -> u64 {
        self.clock.now()
    }
    fn execute(&mut self, caller: Caller, command: Command, deadline: u64) -> Result<Reply> {
        if self.clock.now() >= deadline {
            return Err(Error::Deadline);
        }
        self.expire_grants(self.clock.now());
        match command {
            Command::Version => Ok(Reply::Version(crate::VERSION.into())),
            Command::Host(_) => Err(if caller.administrator {
                Error::Unsupported
            } else {
                Error::Denied
            }),
            Command::Info => Ok(Reply::Info {
                version: CONTROL_VERSION,
                epoch: self.epoch,
                now: self.clock.now(),
            }),
            Command::Inspect(key) => {
                if !self.allowed(caller, key) {
                    return Err(Error::Denied);
                }
                Ok(Reply::Inspection(Box::new(
                    self.inventory[&key.id].device.clone(),
                )))
            }
            Command::Sessions => Ok(Reply::Sessions(
                self.sessions
                    .values()
                    .filter(|lease| caller.administrator || lease.view.peer == caller.peer)
                    .map(|lease| lease.view.id)
                    .collect(),
            )),
            Command::Unshare(key) => {
                if !caller.administrator {
                    return Err(Error::Denied);
                }
                if !self.allowed(caller, key) {
                    return Err(Error::NotFound);
                }
                // Evaluate visibility before removing the former grantees.
                self.emit_inventory(key.id, None);
                self.retain_grants(|id, _| id != key.id);
                let mut cursor = None;
                while let Some(id) = self.next_session(cursor) {
                    cursor = Some(id);
                    if self.sessions[&id].view.devices.contains(&key) {
                        self.drain(id, Error::Denied);
                    }
                }
                Ok(Reply::Done)
            }
            Command::List => Ok(Reply::Devices(
                self.inventory
                    .values()
                    .filter(|d| self.allowed(caller, d.device.key))
                    .map(|d| DeviceInfo {
                        name: d.name.clone(),
                        key: d.device.key,
                        busy: self.busy(d.device.key),
                        shared: self.grants.keys().any(|(id, _)| *id == d.device.key.id),
                        vendor: d.device.wire.vendor_id,
                        product: d.device.wire.product_id,
                        speed: d.device.wire.speed,
                        class: d.device.wire.class,
                    })
                    .collect(),
            )),
            Command::Authorize {
                device,
                peer,
                allow,
            } => self.authorize(caller, device, peer, allow),
            Command::LeaseGrant {
                device,
                peer,
                token,
                ttl_ms,
            } => self.lease_grant(caller, device, peer, token, ttl_ms, false),
            Command::RenewGrant {
                device,
                peer,
                token,
                ttl_ms,
            } => self.lease_grant(caller, device, peer, token, ttl_ms, true),
            Command::ReleaseGrant {
                device,
                peer,
                token,
            } => self.release_grant(caller, device, peer, token),
            Command::Permissions(key) => self.permissions(caller, key),
            Command::Attach(keys) => self.attach(caller, keys, deadline),
            Command::Detach(id) => {
                self.owner(caller, id)?;
                self.drain(id, Error::Cancelled);
                Ok(Reply::Done)
            }
            Command::Status(id) => {
                self.owner(caller, id)?;
                Ok(Reply::Session(self.sessions[&id].view.clone()))
            }
            Command::Heartbeat(id) => {
                self.owner(caller, id)?;
                let l = self.sessions.get_mut(&id).unwrap();
                if l.view.state != SessionState::Active || self.clock.now() >= l.expires {
                    return Err(Error::Deadline);
                }
                l.expires = self.clock.now().saturating_add(self.config.lease_ms);
                Ok(Reply::Done)
            }
            Command::Subscribe => self.subscribe(caller),
            Command::Poll(id) => self.poll_event(caller, id),
            Command::Unsubscribe(id) => self.unsubscribe(caller, id),
            Command::Forget(id) => {
                self.owner(caller, id)?;
                if self.sessions[&id].view.state != SessionState::Closed {
                    return Err(Error::State);
                }
                self.sessions.remove(&id);
                Ok(Reply::Done)
            }
            Command::Shutdown => {
                if !caller.administrator {
                    return Err(Error::Denied);
                }
                self.shutdown();
                Ok(Reply::Done)
            }
        }
    }
}
