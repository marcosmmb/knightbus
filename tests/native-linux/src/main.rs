//! Native CI entry point using the actual Linux controller and shared TLS forwarder.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use knightbus_core::{
        Budget, Error, ResourceLimits, SessionId, platform::ImporterProvider, usbip::WireString,
    };
    use knightbus_linux_importer::native::Provider;
    use knightbus_transport::{host::Remote, importer, security};
    use std::{
        net::TcpStream,
        path::Path,
        task::Poll,
        time::{Duration, Instant},
    };
    const RESOURCES: ResourceLimits = ResourceLimits {
        bytes: 96 * 1024 * 1024,
        requests: 64,
    };
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
    const LIFETIME: Duration = Duration::from_secs(120);
    knightbus_core::diagnostics::stderr();
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let Some(result) = security::command(&args) {
        return result;
    }
    let [data, control, state, fingerprint, bus, stop] = args.as_slice() else {
        return Err("expected DATA CONTROL STATE FINGERPRINT BUS STOP_FILE".into());
    };
    let store = security::Store::open(Path::new(state))?;
    let identity = store.identity()?;
    let peers = store.peers()?;
    let mut remote = Remote::connect(
        TcpStream::connect_timeout(&control.parse()?, CONNECT_TIMEOUT)?,
        &identity,
        &peers,
        security::parse_fingerprint(fingerprint)?,
    )?;
    let stream = remote.usb(
        TcpStream::connect_timeout(&data.parse()?, CONNECT_TIMEOUT)?,
        &identity,
        &peers,
    )?;
    let budget = Budget::new(RESOURCES);
    let operation =
        knightbus_transport::operation::Operation::new(Instant::now() + REQUEST_TIMEOUT, &|| false);
    let mut forwarding = importer::connect_backend_until(
        stream,
        WireString::new(bus.as_bytes())?,
        SessionId {
            epoch: security::epoch()?,
            serial: 1,
        },
        budget.clone(),
        REQUEST_TIMEOUT,
        &operation,
        Provider.capabilities(),
        |_, descriptors, budget| Provider.create(descriptors, budget),
    )?;
    let deadline = Instant::now() + LIFETIME;
    let mut expired = false;
    loop {
        expired |= Instant::now() >= deadline;
        if expired || Path::new(stop).exists() || remote.check().is_err() {
            forwarding.disconnect();
        }
        if let Poll::Ready(result) = forwarding.tick() {
            result?;
            break;
        }
        forwarding.wait();
    }
    drop(forwarding);
    if expired {
        return Err(Error::Deadline.into());
    }
    assert_eq!(budget.usage().bytes, 0);
    assert_eq!(budget.usage().requests, 0);
    println!(
        "Native detach confirmed; remaining budget: {:?}",
        budget.usage()
    );
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Native Linux integration runs only on Linux.");
    std::process::exit(1);
}
