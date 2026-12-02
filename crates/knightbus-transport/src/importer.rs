//! Standard USB/IP stream, bounded framing and request correlation. The caller
//! supplies a stream authenticated by the shared host, or an explicitly authorized
//! raw compatibility connection.
#![forbid(unsafe_code)]
use crate::operation::Operation;
use knightbus_core::{
    DescriptorSet as Descriptors,
    topology::{self as usb, Speed},
};
const MAX_TRANSFER: usize = 1024 * 1024;
const SLOTS: usize = 31;
// Standalone hosts may expose cancellation only as a predicate checked between ticks.
const HOST_CHECK_INTERVAL: Duration = Duration::from_millis(10);
// Native callbacks normally wake sooner; retain a retry for incomplete OS notifications.
const RETIREMENT_RECHECK_INTERVAL: Duration = Duration::from_millis(100);
/// Maximum devices accepted in an authenticated discovery reply.
pub const MAX_DISCOVERY_DEVICES: usize = 128;
// Include every interface record permitted by the protocol's count field.
const MANAGEMENT_FRAME_BYTES: usize = usbip::DEVLIST_HEADER_BYTES
    + MAX_DISCOVERY_DEVICES
        * (usbip::DEVICE_RECORD_BYTES
            + usbip::MAX_DEVICE_INTERFACES * usbip::INTERFACE_RECORD_BYTES);
use knightbus_core::{
    Budget, Buffer, Completion, DecodedMessage, Device, DeviceId, DeviceKey, Error,
    ImporterBackend, MemoryReservation, Result, SessionId, Transfer,
    usbip::{self, Context, Direction, Limits, Message, ReplyContext, SubmitHeader},
};
use std::{
    task::Poll,
    time::{Duration, Instant},
};
// USB/IP fixed fields inspected before handing a frame to the codec.
const USBIP_TRANSFER_HEADER_BYTES: usize = usbip::TRANSFER_HEADER_LEN;
const USBIP_BUS_ID_BYTES: usize = usbip::BUS_ID_BYTES;
const USBIP_RET_SUBMIT: u32 = 3;
const USBIP_RET_UNLINK: u32 = 4;
// Bootstrap request sequences; the forwarder starts after the last one.
const SEQ_DEVICE_DESCRIPTOR: u32 = 1;
const SEQ_CONFIG_HEADER: u32 = 2;
const SEQ_CONFIG_DESCRIPTOR: u32 = 3;
const SEQ_BOS_HEADER: u32 = 4;
const SEQ_BOS_DESCRIPTOR: u32 = 5;
const SEQ_SET_CONFIGURATION: u32 = 4;
const SEQ_GET_CONFIGURATION: u32 = 5;
const DESCRIPTOR_TYPE_SHIFT: u32 = 8; // High byte of GET_DESCRIPTOR wValue.
const LIMITS: Limits = Limits {
    frame_bytes: MAX_TRANSFER + USBIP_TRANSFER_HEADER_BYTES,
    transfer_bytes: MAX_TRANSFER,
    devices: MAX_DISCOVERY_DEVICES,
    iso_packets: 0,
};
/// Import and attach a device with protocol and policy checks.
/// The native factory receives the same admission budget used by every layer.
pub fn connect<D: knightbus_core::importer::Driver>(
    stream: crate::Stream,
    bus_id: usbip::WireString<USBIP_BUS_ID_BYTES>,
    session: SessionId,
    budget: Budget,
    timeout: Duration,
    factory: impl FnOnce(&Budget) -> Result<D> + Send + 'static,
) -> Result<Forwarder<impl ImporterBackend>> {
    connect_until(
        stream,
        bus_id,
        session,
        budget,
        timeout,
        &Operation::new(
            Instant::now().checked_add(timeout).ok_or(Error::Invalid)?,
            &|| false,
        ),
        factory,
    )
}
/// Import with a shared deadline/cancellation scope, then publish natively.
/// `timeout` still bounds subsequent forwarding requests and cleanup.
#[allow(clippy::too_many_arguments)]
pub fn connect_until<
    D: knightbus_core::importer::Driver,
    F: FnOnce(&Budget) -> Result<D> + Send + 'static,
>(
    stream: crate::Stream,
    bus_id: usbip::WireString<USBIP_BUS_ID_BYTES>,
    session: SessionId,
    budget: Budget,
    timeout: Duration,
    operation: &Operation<'_>,
    factory: F,
) -> Result<Forwarder<impl ImporterBackend + use<D, F>>> {
    operation.check()?;
    let mut wire = Wire::new(stream, budget.clone(), timeout, D::CAPABILITIES)?;
    let (device, descriptors) = wire.import_until(bus_id, operation)?;
    operation.check()?;
    let native_budget = budget.clone();
    let backend = knightbus_core::importer::Backend::new(
        move || factory(&native_budget),
        descriptors,
        budget,
    )?;
    operation.check()?;
    Forwarder::new(backend, wire, device, session)
}

/// Imported inventory and the budget credits for its heap-backed topology.
/// Import with a backend factory after descriptor validation, supporting native
/// workers hosted behind a process boundary without changing forwarding policy.
#[allow(clippy::too_many_arguments)]
pub fn connect_backend_until<B: ImporterBackend>(
    stream: crate::Stream,
    bus_id: usbip::WireString<USBIP_BUS_ID_BYTES>,
    session: SessionId,
    budget: Budget,
    timeout: Duration,
    operation: &Operation<'_>,
    capabilities: knightbus_core::Capabilities,
    factory: impl FnOnce(&Device, Descriptors, Budget) -> Result<B>,
) -> Result<Forwarder<B>> {
    operation.check()?;
    let mut wire = Wire::new(stream, budget.clone(), timeout, capabilities)?;
    let (device, descriptors) = wire.import_until(bus_id, operation)?;
    operation.check()?;
    let backend = factory(device.device(), descriptors, budget)?;
    operation.check()?;
    Forwarder::new(backend, wire, device, session)
}

/// Imported inventory and the budget credits for its heap-backed topology.
/// Keep this owner alive while using its device metadata.
pub struct ImportedDevice {
    device: Device,
    _storage: MemoryReservation,
}
impl ImportedDevice {
    /// Borrow validated inventory without releasing its storage charge.
    pub fn device(&self) -> &Device {
        &self.device
    }
}
/// An authorized stream used to import and validate a remote device before publication.
pub struct Wire {
    connection: crate::Connection,
    budget: Budget,
    timeout: Duration,
    imported: bool,
    capabilities: knightbus_core::Capabilities,
}
impl Wire {
    /// Use the same aggregate budget for framing, descriptors and native requests.
    pub fn new(
        stream: crate::Stream,
        budget: Budget,
        timeout: Duration,
        capabilities: knightbus_core::Capabilities,
    ) -> Result<Self> {
        capabilities.validate()?;
        if capabilities.requests > SLOTS {
            return Err(Error::Unsupported);
        }
        let limits = Limits {
            transfer_bytes: capabilities.transfer_bytes,
            frame_bytes: capabilities
                .transfer_bytes
                .checked_add(USBIP_TRANSFER_HEADER_BYTES + capabilities.iso_packets * 16)
                .ok_or(Error::Exhausted)?
                .max(MANAGEMENT_FRAME_BYTES),
            iso_packets: capabilities.iso_packets,
            ..LIMITS
        };
        Ok(Self {
            connection: crate::Connection::new(stream, budget.clone(), limits, timeout)?,
            budget,
            timeout,
            imported: false,
            capabilities,
        })
    }
    /// Read the authorized USB/IP inventory without importing or claiming a device.
    pub fn list(&mut self) -> Result<Vec<usbip::ListedDevice>> {
        self.list_until(&Operation::new(Instant::now() + self.timeout, &|| false))
    }
    /// Discover within the same operation as connection setup.
    pub fn list_until(&mut self, operation: &Operation<'_>) -> Result<Vec<usbip::ListedDevice>> {
        if self.imported {
            return Err(Error::State);
        }
        let reply = self.exchange(
            &Message::DevListRequest,
            Context::ManagementReplies,
            operation,
        )?;
        match reply.message() {
            Message::DevListReply { status: 0, devices } => Ok(devices.clone()),
            _ => Err(Error::Denied),
        }
    }
    fn exchange(
        &mut self,
        message: &Message,
        context: Context,
        operation: &Operation<'_>,
    ) -> Result<DecodedMessage> {
        operation.check()?;
        self.connection.send(message)?;
        loop {
            operation.check()?;
            self.connection.flush()?;
            if let Some(reply) = self.connection.receive(|_, _| Ok(context))? {
                operation.check()?;
                return Ok(reply);
            }
            if self.connection.take_progress() {
                std::thread::yield_now();
            } else {
                self.connection.wait(operation.wait()?)?;
            }
        }
    }
    /// Exclusively import an authorized device, validate its EP0 descriptors,
    /// then select and verify its sole supported configuration before native
    /// publication. This changes the remote device's configuration/alternate state.
    pub fn import(
        &mut self,
        bus_id: usbip::WireString<USBIP_BUS_ID_BYTES>,
    ) -> Result<(ImportedDevice, Descriptors)> {
        self.import_until(
            bus_id,
            &Operation::new(Instant::now() + self.timeout, &|| false),
        )
    }
    /// Keep one deadline across import and all descriptor/configuration exchanges.
    pub fn import_until(
        &mut self,
        bus_id: usbip::WireString<USBIP_BUS_ID_BYTES>,
        operation: &Operation<'_>,
    ) -> Result<(ImportedDevice, Descriptors)> {
        if self.imported {
            return Err(Error::State);
        }
        self.imported = true;
        let result = self.import_inner(bus_id, operation);
        if result.is_err() {
            self.connection.close();
        }
        result
    }
    fn import_inner(
        &mut self,
        bus_id: usbip::WireString<USBIP_BUS_ID_BYTES>,
        operation: &Operation<'_>,
    ) -> Result<(ImportedDevice, Descriptors)> {
        let reply = self.exchange(
            &Message::ImportRequest(bus_id.clone()),
            Context::ManagementReplies,
            operation,
        )?;
        let metadata = match reply.message() {
            Message::ImportReply {
                status: 0,
                device: Some(d),
            } if d.bus_id == bus_id => (**d).clone(),
            _ => return Err(Error::Denied),
        };
        let id = metadata.wire_id().map_err(|_| Error::Invalid)?;
        let speed = Speed::try_from(metadata.speed).map_err(|_| Error::Unsupported)?;
        let (descriptors, config) = self.read_descriptors(id, speed, operation)?;
        self.capabilities.descriptors(&descriptors)?;
        if descriptors.topology().vid != metadata.vendor_id
            || descriptors.topology().pid != metadata.product_id
            // Unconfigured devices advertise no active interfaces. Their raw
            // descriptors still describe the configurations we can select.
            || (metadata.configuration == 0 && metadata.interfaces != 0)
            || (metadata.configuration != 0
                && (descriptors.topology().interfaces != metadata.interfaces
                    || descriptors.topology().configuration != metadata.configuration))
            || metadata.configurations != 1
        {
            return Err(Error::Invalid);
        }
        let mut device = self.inventory(id, metadata, config.as_slice())?;
        self.select_configuration(id, speed, descriptors.topology().configuration, operation)?;
        device.device.wire.configuration = descriptors.topology().configuration;
        device.device.wire.interfaces = descriptors.topology().interfaces;
        Ok((device, descriptors))
    }
    fn read_descriptors(
        &mut self,
        id: u32,
        speed: Speed,
        operation: &Operation<'_>,
    ) -> Result<(Descriptors, Buffer)> {
        let device = self.descriptor(
            id,
            SEQ_DEVICE_DESCRIPTOR,
            u16::from(usb::device::TYPE) << DESCRIPTOR_TYPE_SHIFT,
            usb::device::BYTES as u16,
            operation,
        )?;
        let config_header = self.descriptor(
            id,
            SEQ_CONFIG_HEADER,
            u16::from(usb::configuration::TYPE) << DESCRIPTOR_TYPE_SHIFT,
            usb::configuration::BYTES as u16,
            operation,
        )?;
        if config_header.as_slice().len() != usb::configuration::BYTES {
            return Err(Error::Invalid);
        }
        let length = usb::u16_at(config_header.as_slice(), usb::configuration::TOTAL_LENGTH);
        if !(usb::configuration::BYTES..=self.capabilities.descriptor_bytes)
            .contains(&usize::from(length))
        {
            return Err(Error::Unsupported);
        }
        let config = self.descriptor(
            id,
            SEQ_CONFIG_DESCRIPTOR,
            u16::from(usb::configuration::TYPE) << DESCRIPTOR_TYPE_SHIFT,
            length,
            operation,
        )?;
        let bos = if speed.superspeed() {
            let header = self.descriptor(
                id,
                SEQ_BOS_HEADER,
                u16::from(usb::BOS_TYPE) << DESCRIPTOR_TYPE_SHIFT,
                usb::BOS_HEADER as u16,
                operation,
            )?;
            if header.as_slice().len() != usb::BOS_HEADER
                || header.as_slice()[0] != usb::BOS_HEADER as u8
                || header.as_slice()[usb::DESCRIPTOR_TYPE] != usb::BOS_TYPE
            {
                return Err(Error::Invalid);
            }
            let length = usb::u16_at(header.as_slice(), usb::BOS_TOTAL_LENGTH);
            if !(usb::BOS_HEADER..=self.capabilities.descriptor_bytes)
                .contains(&usize::from(length))
            {
                return Err(Error::Invalid);
            }
            self.descriptor(
                id,
                SEQ_BOS_DESCRIPTOR,
                u16::from(usb::BOS_TYPE) << DESCRIPTOR_TYPE_SHIFT,
                length,
                operation,
            )?
        } else {
            self.budget.buffer(0)?
        };
        let descriptors = Descriptors::new(
            &self.budget,
            device.as_slice(),
            config.as_slice(),
            bos.as_slice(),
            speed,
        )?;
        Ok((descriptors, config))
    }
    fn inventory(
        &self,
        id: u32,
        mut metadata: usbip::Device,
        config: &[u8],
    ) -> Result<ImportedDevice> {
        // Internal inventory key is independent of the exporter's textual bus ID.
        let key = DeviceKey {
            id: DeviceId(u64::from(id) + 1),
            generation: 1,
        };
        metadata.bus_id = key.id.bus_id();
        // Reserve the descriptor-bounded maximum before constructing any Vec.
        // Exact reservations below avoid geometric growth in nested vectors.
        let storage = self.budget.reserve_memory(
            std::mem::size_of::<knightbus_core::Configuration>()
                + usb::MAX_SETTINGS * std::mem::size_of::<knightbus_core::Interface>()
                + (config.len() / usb::endpoint::MIN_BYTES)
                    * std::mem::size_of::<knightbus_core::Endpoint>(),
        )?;
        let configurations = configurations(config)?;
        let device = Device {
            key,
            wire: metadata,
            configurations,
        };
        if device.storage_bytes()? > storage.bytes() {
            return Err(Error::Exhausted);
        }
        Ok(ImportedDevice {
            device,
            _storage: storage,
        })
    }
    fn select_configuration(
        &mut self,
        id: u32,
        speed: Speed,
        configuration: u8,
        operation: &Operation<'_>,
    ) -> Result<()> {
        // Establish and verify configuration/alternate-zero state before
        // publishing native endpoints, regardless of native startup ordering.
        self.control(
            id,
            SEQ_SET_CONFIGURATION + if speed.superspeed() { 2 } else { 0 },
            usb::setup(
                usb::RECIPIENT_DEVICE,
                usb::SET_CONFIGURATION,
                configuration.into(),
                0,
                0,
            ),
            0,
            operation,
        )?;
        if self
            .control(
                id,
                SEQ_GET_CONFIGURATION + if speed.superspeed() { 2 } else { 0 },
                usb::READ_CONFIGURATION,
                1,
                operation,
            )?
            .as_slice()
            != [configuration]
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    fn descriptor(
        &mut self,
        id: u32,
        sequence: u32,
        value: u16,
        length: u16,
        operation: &Operation<'_>,
    ) -> Result<Buffer> {
        self.control(
            id,
            sequence,
            usb::setup(usb::DIRECTION_IN, usb::GET_DESCRIPTOR, value, 0, length),
            length,
            operation,
        )
    }
    fn control(
        &mut self,
        id: u32,
        sequence: u32,
        setup: [u8; usb::SETUP_SIZE],
        length: u16,
        operation: &Operation<'_>,
    ) -> Result<Buffer> {
        let header = SubmitHeader {
            seqnum: sequence,
            device_id: id,
            direction: if setup[usb::SETUP_TYPE] & usb::DIRECTION_IN != 0 {
                Direction::In
            } else {
                Direction::Out
            },
            endpoint: 0,
            transfer_flags: 0,
            transfer_buffer_length: length.into(),
            start_frame: 0,
            number_of_packets: 0,
            interval: 0,
            setup,
        };
        let reply = self.exchange(
            &Message::Submit(header.with_payload(vec![], vec![])),
            Context::Replies(Some((&header).into())),
            operation,
        )?;
        match reply.message() {
            Message::ReturnSubmit(r)
                if r.status == 0
                    && r.request.seqnum == sequence
                    && r.data.len() == length as usize =>
            {
                let mut b = self.budget.buffer(length.into())?;
                b.as_mut_slice().copy_from_slice(&r.data);
                Ok(b)
            }
            _ => Err(Error::Unavailable),
        }
    }
}
struct Pending {
    transfer: Option<Transfer>,
    context: ReplyContext,
    unlink: Option<u32>,
    cancel: bool,
    started: Instant,
    cancel_started: Option<Instant>,
}
/// One active importer data plane, driven with bounded work per tick. Both host
/// modes use this type and the same native backend. Nothing passes through GUI IPC.
pub struct Forwarder<B: ImporterBackend> {
    backend: knightbus_core::Importer<B, crate::Mono>,
    wire: Wire,
    device_id: u32,
    pending: [Option<Pending>; SLOTS],
    sequence: u32,
    idle: bool,
    error: Option<Error>,
    timeout: Duration,
    _metadata: MemoryReservation,
}
impl<B: ImporterBackend> Forwarder<B> {
    /// Compose an authorized imported stream with its native attachment. Uses
    /// wire sequences after the descriptor/configuration requests in `import`.
    /// Timeout bounds attach, control requests, cancellation and cleanup. Idle
    /// bulk/interrupt requests await native cancellation; hosts must separately
    /// enforce session leases and aggregate resource/connection limits.
    pub fn new(backend: B, wire: Wire, device: ImportedDevice, session: SessionId) -> Result<Self> {
        let budget = wire.budget.clone();
        let timeout = wire.timeout;
        if session.epoch == 0 || session.serial == 0 {
            return Err(Error::Invalid);
        }
        let metadata = budget.reserve_memory(std::mem::size_of::<Self>())?;
        let sequence = SEQ_GET_CONFIGURATION
            + if matches!(device.device().wire.speed, 5 | 6) {
                2
            } else {
                0
            };
        let mut backend = knightbus_core::Importer::new(
            backend,
            crate::Mono::default(),
            timeout.as_millis() as u64,
            budget.clone(),
        )?;
        backend.set_waker(Some(wire.connection.waker()));
        let device_id = device.device.wire.wire_id().map_err(|_| Error::Invalid)?;
        backend.attach(session, device.device, timeout.as_millis() as u64)?;
        Ok(Self {
            backend,
            wire,
            device_id,
            pending: std::array::from_fn(|_| None),
            sequence,
            idle: true,
            error: None,
            timeout,
            _metadata: metadata,
        })
    }
    /// Validated metadata while the attachment remains owned.
    pub fn device(&self) -> Option<&Device> {
        self.backend.device()
    }
    /// Native attachment state; Active is reported only after native confirmation.
    pub fn state(&self) -> knightbus_core::ImporterState {
        self.backend.state()
    }
    /// Stop admission and request native retirement, including a partial attach.
    pub fn disconnect(&mut self) {
        self.backend.disconnect();
        self.wire.connection.close();
    }
    /// Standalone scheduling between ticks. Ready work yields; idle work waits
    /// for socket/backend events, at most 10 ms for host stop/deadline checks.
    /// Cleanup retains bounded retries until native retirement is confirmed.
    pub fn wait(&mut self) {
        if !self.idle {
            std::thread::yield_now();
        } else if matches!(
            self.backend.state(),
            knightbus_core::ImporterState::Draining | knightbus_core::ImporterState::Quarantined
        ) {
            self.wire.connection.close();
            let wait = self
                .backend
                .next_wakeup()
                .unwrap_or(RETIREMENT_RECHECK_INTERVAL)
                .min(RETIREMENT_RECHECK_INTERVAL);
            if let Err(error) = self.wire.connection.wait_backend(wait) {
                self.error = Some(error);
            }
        } else if let Err(error) = self.wire.connection.wait(HOST_CHECK_INTERVAL) {
            self.error = Some(error);
            self.disconnect();
        }
    }
    /// Advance a bounded amount of I/O. Ready means native removal was confirmed;
    /// an error never implies that a stalled backend released its resources.
    pub fn tick(&mut self) -> Poll<Result<()>> {
        use knightbus_core::ImporterState;
        self.backend.tick();
        if self.backend.state() == ImporterState::Active
            && let Err(error) = self.advance()
        {
            self.error = Some(error);
            self.disconnect();
            self.backend.tick();
        }
        match self.backend.state() {
            ImporterState::Idle => {
                self.pending.iter_mut().for_each(|p| *p = None);
                return Poll::Ready(self.error.or(self.backend.error()).map_or(Ok(()), Err));
            }
            ImporterState::Quarantined => return Poll::Ready(Err(Error::Cleanup)),
            _ => {}
        }
        self.idle = !self.wire.connection.take_progress();
        Poll::Pending
    }
    fn next_sequence(&mut self) -> Result<u32> {
        loop {
            self.sequence = usbip::next_sequence(self.sequence);
            if !self
                .pending
                .iter()
                .flatten()
                .any(|p| p.context.seqnum == self.sequence || p.unlink == Some(self.sequence))
            {
                return Ok(self.sequence);
            }
        }
    }
    fn advance(&mut self) -> Result<()> {
        self.wire.connection.flush()?;
        self.send_cancellations()?;
        self.send_next_transfer()?;
        self.receive_completions()?;
        self.check_deadlines()?;
        self.wire.connection.flush()
    }

    fn send_cancellations(&mut self) -> Result<()> {
        // Collect and send cancellation before competing for the single output
        // slot with a new SUBMIT. An already queued frame still finishes first.
        for _ in 0..SLOTS {
            let Some(seq) = self.backend.next_cancellation() else {
                break;
            };
            if let Some(p) = self.pending.iter_mut().flatten().find(|p| {
                p.transfer
                    .as_ref()
                    .is_some_and(|t| t.header().seqnum == seq)
            }) {
                p.cancel = true;
                p.cancel_started.get_or_insert_with(Instant::now);
            }
        }
        if self.wire.connection.writable()
            && let Some(index) = self.pending.iter().position(|p| {
                p.as_ref()
                    .is_some_and(|p| p.cancel && p.unlink.is_none() && p.transfer.is_some())
            })
        {
            let seq = self.next_sequence()?;
            let p = self.pending[index].as_mut().unwrap();
            self.wire.connection.send(&Message::Unlink {
                seqnum: seq,
                device_id: self.device_id,
                target_seqnum: p.context.seqnum,
            })?;
            p.unlink = Some(seq);
        }
        Ok(())
    }

    fn send_next_transfer(&mut self) -> Result<()> {
        // Refresh native state between frames so new cancellation wins the next slot.
        for _ in 0..SLOTS {
            self.backend.tick();
            if self.backend.state() != knightbus_core::ImporterState::Active {
                break;
            }
            self.send_cancellations()?;
            if !self.wire.connection.writable() {
                break;
            }
            let Some(slot) = self.pending.iter().position(Option::is_none) else {
                break;
            };
            let Some(transfer) = self.backend.next_transfer() else {
                break;
            };
            let transfer = transfer?;
            let mut header = *transfer.header();
            header.seqnum = self.next_sequence()?;
            let context = (&header).into();
            self.wire.connection.send(usbip::Frame::Submit {
                header: &header,
                data: if header.direction == Direction::Out {
                    transfer.buffer()
                } else {
                    &[]
                },
                packets: transfer.layout(),
            })?;
            self.pending[slot] = Some(Pending {
                transfer: Some(transfer),
                context,
                unlink: None,
                cancel: false,
                started: Instant::now(),
                cancel_started: None,
            });
            self.wire.connection.flush()?;
        }
        Ok(())
    }

    fn receive_completions(&mut self) -> Result<()> {
        for _ in 0..SLOTS {
            let pending = &self.pending;
            let Some(message) = self.wire.connection.receive(|command, seq| match command {
                USBIP_RET_SUBMIT => pending
                    .iter()
                    .flatten()
                    .find(|p| p.context.seqnum == seq && p.transfer.is_some())
                    .map(|p| Context::Replies(Some(p.context)))
                    .ok_or(Error::Invalid),
                USBIP_RET_UNLINK if pending.iter().flatten().any(|p| p.unlink == Some(seq)) => {
                    Ok(Context::Replies(None))
                }
                _ => Err(Error::Invalid),
            })?
            else {
                break;
            };
            match message.message() {
                Message::ReturnSubmit(reply) => self.complete_submit(reply)?,
                Message::ReturnUnlink { seqnum, status } => {
                    self.complete_unlink(*seqnum, *status)?
                }
                _ => return Err(Error::Invalid),
            }
        }
        Ok(())
    }

    fn check_deadlines(&self) -> Result<()> {
        if self.pending.iter().flatten().any(|p| {
            // An idle HID interrupt or bulk read can legitimately wait for
            // data indefinitely. Only EP0 and a requested cancellation have
            // a device-response deadline; framing/write deadlines remain in Wire.
            let start = p.cancel_started.or_else(|| {
                p.transfer
                    .as_ref()
                    .filter(|t| t.header().endpoint == 0)
                    .map(|_| p.started)
            });
            start.is_some_and(|start| start.elapsed() >= self.timeout)
        }) {
            return Err(Error::Deadline);
        }
        Ok(())
    }

    fn complete_submit(&mut self, reply: &usbip::ReturnSubmit) -> Result<()> {
        let index = self
            .pending
            .iter()
            .position(|p| {
                p.as_ref()
                    .is_some_and(|p| p.context.seqnum == reply.request.seqnum)
            })
            .ok_or(Error::Invalid)?;
        let p = self.pending[index].as_mut().unwrap();
        let transfer = p.transfer.take().ok_or(Error::Invalid)?;
        self.backend
            .complete(Completion::from_reply(transfer, reply)?)
            .map_err(|_| Error::Internal)?;
        if p.unlink.is_none() {
            self.pending[index] = None;
        }
        Ok(())
    }
    fn complete_unlink(&mut self, seqnum: u32, status: i32) -> Result<()> {
        let index = self
            .pending
            .iter()
            .position(|p| p.as_ref().is_some_and(|p| p.unlink == Some(seqnum)))
            .ok_or(Error::Invalid)?;
        let p = self.pending[index].as_mut().unwrap();
        p.unlink = None;
        if status == usbip::status::CONNECTION_RESET {
            let mut transfer = p.transfer.take().ok_or(Error::Invalid)?;
            for packet in transfer.packets_mut() {
                packet.status = usbip::status::CONNECTION_RESET;
                packet.actual_length = 0;
            }
            self.backend
                .complete(Completion {
                    transfer,
                    status: usbip::status::CONNECTION_RESET,
                    actual_length: 0,
                    start_frame: 0,
                })
                .map_err(|_| Error::Internal)?;
        } else if status > 0 {
            return Err(Error::Invalid);
        }
        // A failed unlink leaves the submit alive; never send repeated
        // unlinks or free its owner before the eventual reply.
        p.cancel = false;
        if p.transfer.is_none() {
            self.pending[index] = None;
        }
        Ok(())
    }
}
impl<B: ImporterBackend> Drop for Forwarder<B> {
    fn drop(&mut self) {
        self.disconnect();
        self.backend.set_waker(None);
    }
}

// Preserve exact vector capacity within the pre-admitted metadata bound.
fn configurations(bytes: &[u8]) -> Result<Vec<knightbus_core::Configuration>> {
    let configuration = knightbus_core::descriptors::configuration(bytes)?;
    let mut result = Vec::new();
    result.try_reserve_exact(1).map_err(|_| Error::Exhausted)?;
    result.push(configuration);
    Ok(result)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod bootstrap_tests;
