use super::*;

impl<B: ExporterBackend, C: Clock> Engine<B, C> {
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
                let credit = self
                    .budget
                    .reserve(std::mem::size_of::<((DeviceId, PeerId), Credit)>(), 0)?;
                entry.insert(credit);
            }
        } else {
            self.grants.remove(&(device.id, peer));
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
                self.grants.retain(|(id, _), _| *id != key.id);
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
