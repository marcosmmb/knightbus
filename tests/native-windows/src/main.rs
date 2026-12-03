//! CI entry point: real native provider and TLS host, plus a UDE peripheral fixture.
#![forbid(unsafe_code)]
#[cfg(windows)]
mod fixture;
#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use knightbus_core::{exporter::Group, platform::*, *};
    use knightbus_transport::{exporter::Mono, host, local, security};
    use std::{net::TcpListener, path::Path};
    const RESOURCES: ResourceLimits = ResourceLimits {
        bytes: 96 * 1024 * 1024,
        requests: 64,
    };
    const LEASE_MS: u64 = 60_000;
    knightbus_core::diagnostics::stderr();
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let Some(result) = security::command(&args).or_else(|| host::command(&args)) {
        return result;
    }
    let provider = knightbus_platform::exporter().ok_or(Error::Unsupported)?;
    match args.as_slice() {
        [mode, ..] if mode == "fixture" => fixture::run(),
        [mode] if mode == "list" => {
            let list: Vec<_> = provider.list(Inventory::Shareable)?.iter().map(|d| serde_json::json!({"registry": d.registry, "vendor": d.vendor, "product": d.product})).collect();
            println!("{}", serde_json::to_string(&list)?); Ok(())
        },
        [mode, registry] if mode == "inspect" => { println!("{:?}", provider.inspect(registry.parse()?)?); Ok(()) },
        [mode, registry, data, control, state, peer, management] if mode == "exporter" => {
            let store = security::Store::open(Path::new(state))?;
            let identity = store.identity()?; let peers = store.peers()?;
            let peer = security::parse_fingerprint(peer)?;
            if !peers.contains(peer) { return Err(Error::Denied.into()); }
            let mut engine = Engine::new(Mono::default(), Config { resources: RESOURCES, devices: 1, lease_ms: LEASE_MS, ..Config::default() }, security::epoch()?, |_| Ok(Group::default()))?;
            let budget = engine.budget();
            let prepared = provider.prepare(Capture {registry: registry.parse()?, generation: security::epoch()?, storage_unmounted: false}, &budget)?;
            let device = prepared.device; let key = device.key;
            engine.register_backend(device.clone(), prepared.name, |group| group.insert(&device, prepared.backend, &budget))?;
            engine.execute(Caller {peer, administrator:true}, Command::Authorize {device:key,peer,allow:true}, u64::MAX)?;
            let usb = TcpListener::bind(data)?; let control = TcpListener::bind(control)?;
            let management = local::Listener::bind(Path::new(management))?;
            println!("usb={} control={}",usb.local_addr()?,control.local_addr()?);
            host::Host::new(engine,identity,peers).run(usb,control,Some(&management),Some(&store))?;
            assert_eq!(budget.usage(),Usage::default());
            println!("Native exporter retired; budget={:?}",budget.usage()); Ok(())
        },
        _ => Err("expected fixture | list | inspect REGISTRY | exporter REGISTRY DATA CONTROL STATE PEER MANAGEMENT".into()),
    }
}
#[cfg(not(windows))]
fn main() {
    eprintln!("Native Windows integration requires Windows");
    std::process::exit(1);
}
