//! Importer hosting. Only lifecycle metadata crosses control IPC; the existing
//! transport Forwarder and native backend own every USB request.
#[cfg(any(windows, target_os = "linux"))]
use crate::policy::ATTACH_TIMEOUT_MS;
use crate::{
    config::{Configuration, Role},
    policy::CONTROL_TIMEOUT_MS,
};
use knightbus_core::*;
use knightbus_transport::operation::Operation;
use knightbus_transport::{
    host::Remote,
    security::{Identity, Peers, Store},
};
use std::time::{Duration, Instant};

// Covers the full inventory, including conservative decoder reallocation charges
// and TLS storage. This is an admission ceiling, not an upfront allocation.
const DISCOVERY_RESOURCES: ResourceLimits = ResourceLimits {
    bytes: 32 * 1024 * 1024,
    requests: 4,
};
// Discovery carries metadata only and never admits native transfer work.
const DISCOVERY_CAPABILITIES: Capabilities = Capabilities {
    transfer_bytes: 1024,
    requests: 1,
    iso_packets: 0,
    speeds: knightbus_core::topology::Speed::ALL_MASK,
    descriptor_bytes: 4096,
    configurations: 1,
    remote_wakeup: false,
};

pub(crate) fn connect(
    config: &Configuration,
    operation: &Operation<'_>,
) -> Result<(knightbus_transport::Stream, Remote)> {
    let store = Store::open(&config.state)?;
    connect_with_trust(config, &store.identity()?, &store.peers()?, operation)
}
fn connect_with_trust(
    config: &Configuration,
    identity: &Identity,
    peers: &Peers,
    operation: &Operation<'_>,
) -> Result<(knightbus_transport::Stream, Remote)> {
    let Role::Importer { peer } = config.role else {
        return Err(Error::Invalid);
    };
    operation.check()?;
    let mut remote = Remote::connect_until(
        operation.connect(config.control)?,
        identity,
        peers,
        peer,
        operation,
    )?;
    let stream = remote.usb_until(operation.connect(config.usb)?, identity, peers, operation)?;
    Ok((stream, remote))
}
/// Authenticated discovery at explicitly configured addresses. No device is claimed.
pub(crate) fn discover(config: &Configuration) -> Result<Vec<usbip::ListedDevice>> {
    discover_until(
        config,
        &Operation::new(
            Instant::now() + Duration::from_millis(CONTROL_TIMEOUT_MS),
            &|| false,
        ),
    )
}
fn discover_until(
    config: &Configuration,
    operation: &Operation<'_>,
) -> Result<Vec<usbip::ListedDevice>> {
    let (stream, _remote) = connect(config, operation)?;
    inventory(stream, operation)
}
fn inventory(
    stream: knightbus_transport::Stream,
    operation: &Operation<'_>,
) -> Result<Vec<usbip::ListedDevice>> {
    knightbus_transport::importer::Wire::new(
        stream,
        Budget::new(DISCOVERY_RESOURCES),
        Duration::from_millis(CONTROL_TIMEOUT_MS),
        DISCOVERY_CAPABILITIES,
    )?
    .list_until(operation)
}
#[cfg(not(any(windows, target_os = "linux")))]
pub(crate) fn start(_: &Configuration) -> Result<crate::Runtime> {
    Err(Error::Unsupported)
}
#[cfg(any(windows, target_os = "linux"))]
pub(crate) use host::start;

#[cfg(any(windows, target_os = "linux", test))]
mod host;

#[cfg(test)]
mod discovery_tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn discovery_budget_covers_the_full_inventory_and_interface_limits() {
        for count in [4, 128, 129] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            let server = std::thread::spawn(move || {
                let limits = usbip::Limits {
                    devices: 129,
                    ..usbip::Limits::default()
                };
                assert_eq!(
                    usbip::read_message(
                        &mut peer,
                        usbip::Context::Management,
                        limits,
                        &mut |_| Ok(())
                    )
                    .unwrap(),
                    Some(usbip::Message::DevListRequest)
                );
                let devices = (0..count)
                    .map(|id| usbip::ListedDevice {
                        device: usbip::Device {
                            path: usbip::WireString::new(b"fixture").unwrap(),
                            bus_id: DeviceId(id).bus_id(),
                            bus_number: 1,
                            device_number: id as u32,
                            speed: 2,
                            vendor_id: 1,
                            product_id: 1,
                            device_bcd: 0x100,
                            class: 0,
                            subclass: 0,
                            protocol: 0,
                            configuration: 1,
                            configurations: 1,
                            interfaces: 255,
                        },
                        interfaces: vec![
                            usbip::Interface {
                                class: 3,
                                subclass: 0,
                                protocol: 0
                            };
                            255
                        ],
                    })
                    .collect();
                // Oversized input can be rejected before the server finishes writing.
                let _ = usbip::write_message(
                    &mut peer,
                    &usbip::Message::DevListReply { status: 0, devices },
                    limits,
                    &mut |_| Ok(()),
                );
            });
            let stream = knightbus_transport::Stream::insecure_loopback(socket).unwrap();
            let operation = Operation::new(Instant::now() + Duration::from_secs(5), &|| false);
            let result = inventory(stream, &operation);
            if count <= 128 {
                let devices = result.unwrap();
                assert_eq!(devices.len(), count as usize);
                assert!(devices.iter().all(|device| device.interfaces.len() == 255));
            } else {
                assert_eq!(result, Err(Error::Invalid));
            }
            server.join().unwrap();
        }
    }
}
