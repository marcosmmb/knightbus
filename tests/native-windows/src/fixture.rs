//! OS-visible peripheral fixture using the real UDE adapter, with no forwarding.
#![forbid(unsafe_code)]
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    use knightbus_core::{platform::ImporterProvider, *};
    use knightbus_windows_importer::native::Provider;
    use std::{
        io::{BufRead, Write},
        path::Path,
        task::Poll,
        time::{Duration, Instant},
    };
    const LIFETIME: Duration = Duration::from_secs(1200);
    const POLL: Duration = Duration::from_millis(1);
    const CLEANUP: Duration = Duration::from_secs(30);
    const RESOURCES: ResourceLimits = ResourceLimits {
        bytes: 96 * 1024 * 1024,
        requests: 64,
    };
    let args: Vec<_> = std::env::args().skip(2).collect();
    let [device, configuration, stop] = args.as_slice() else {
        return Err("expected DEVICE CONFIGURATION STOP_FILE".into());
    };
    let descriptor = std::fs::read(device)?;
    let config = std::fs::read(configuration)?;
    let budget = Budget::new(RESOURCES);
    let descriptors =
        DescriptorSet::new(&budget, &descriptor, &config, &[], topology::Speed::High)?;
    let device = descriptors::device(
        DeviceKey {
            id: DeviceId(1),
            generation: 1,
        },
        descriptors::Address {
            path: b"native-windows-fixture",
            bus: 1,
            device: 1,
        },
        topology::Speed::High as u32,
        &descriptor,
        &[config],
        1,
    )?;
    let mut backend = Provider.create(descriptors, budget.clone())?;
    let session = SessionId {
        epoch: 1,
        serial: 1,
    };
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let deadline = Instant::now() + LIFETIME;
    let result = (|| -> std::result::Result<(), Box<dyn std::error::Error>> {
        loop {
            if Instant::now() >= deadline || Path::new(stop).exists() {
                break;
            }
            if let Poll::Ready(result) = backend.attach(session, &device) {
                result?;
            }
            while backend.next_cancellation(session).is_some() {}
            if let Some(transfer) = backend.next_transfer(session, &budget) {
                let mut transfer = transfer?;
                let header = transfer.header();
                writeln!(
                    output,
                    "{}",
                    serde_json::json!({"endpoint": header.endpoint, "input": header.direction == usbip::Direction::In, "setup": header.setup, "payload": transfer.buffer(), "length": transfer.buffer().len()})
                )?;
                output.flush()?;
                let mut line = String::new();
                if input.read_line(&mut line)? == 0 {
                    return Err("peripheral controller closed".into());
                }
                let response: serde_json::Value = serde_json::from_str(&line)?;
                let data: Vec<u8> = serde_json::from_value(response["data"].clone())?;
                if data.len() > transfer.buffer().len() {
                    return Err("oversized peripheral reply".into());
                }
                let length = if header.direction == usbip::Direction::In {
                    data.len()
                } else {
                    transfer.buffer().len()
                };
                transfer.buffer_mut()[..data.len()].copy_from_slice(&data);
                let status: i32 = serde_json::from_value(response["status"].clone())?;
                let mut completion = Completion {
                    transfer,
                    status,
                    actual_length: if status == 0 { length as u32 } else { 0 },
                    start_frame: 0,
                };
                loop {
                    match backend.complete(session, completion) {
                        Ok(()) => break,
                        Err(returned) => completion = returned,
                    }
                    if Instant::now() >= deadline {
                        return Err("peripheral completion timeout".into());
                    }
                    std::thread::sleep(POLL);
                }
            } else {
                std::thread::sleep(POLL);
            }
        }
        Ok(())
    })();
    let deadline = Instant::now() + CLEANUP;
    loop {
        if let Poll::Ready(result) = backend.detach(session) {
            result?;
            break;
        }
        if Instant::now() >= deadline {
            return Err("peripheral detach timeout".into());
        }
        std::thread::sleep(POLL);
    }
    drop(backend);
    assert_eq!(budget.usage(), Usage::default());
    result
}
