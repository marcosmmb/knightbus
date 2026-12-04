//! Native companion process; its management endpoint never carries USB transfers.
#![forbid(unsafe_code)]
#![cfg_attr(windows, windows_subsystem = "windows")]
use knightbus_sdk::{Runtime, config::Configuration, core::Error, ipc::local::Listener};
use std::path::Path;
#[cfg(target_os = "macos")]
mod install;
mod supervisor;
fn run() -> Result<(), Error> {
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    supervisor::initialize(&mut args)?;
    if matches!(args.as_slice(), [arg] if arg == "--version" || arg == "-V") {
        println!("KnightBus daemon {}", knightbus_sdk::core::VERSION);
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    if let [mode, source] = args.as_slice()
        && mode == "--setup-native-service"
    {
        return install::setup_from_terminal(Path::new(source));
    }
    #[cfg(target_os = "macos")]
    if let [mode, uid, source, fingerprint] = args.as_slice()
        && mode == "--install-desktop-service"
    {
        return install::install(
            uid.parse().map_err(|_| Error::Invalid)?,
            Path::new(source),
            fingerprint,
        );
    }
    #[cfg(target_os = "macos")]
    if let [mode, uid] = args.as_slice()
        && mode == "--start-desktop-service"
    {
        return install::restart(uid.parse().map_err(|_| Error::Invalid)?);
    }
    if args.is_empty() || matches!(args.as_slice(), [help] if help == "--help") {
        println!(
            "usage: knightbusd CONFIG ENDPOINT | --desktop STATE ENDPOINT [--identity-protection account|owner-only]\nmacOS root service: --desktop-user STATE ENDPOINT UID | --desktop-app-user STATE ENDPOINT UID\nCreate a private endpoint parent first. Stop with knightbus manage ENDPOINT shutdown."
        );
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    if let [mode, state, endpoint, uid] = args.as_slice()
        && (mode == "--desktop-user" || mode == "--desktop-app-user")
    {
        if state != knightbus_sdk::macos::IDENTITY_DIR || endpoint != knightbus_sdk::SYSTEM_ENDPOINT
        {
            return Err(Error::Denied);
        }
        let app_context = mode == "--desktop-app-user";
        if app_context
            && knightbus_sdk::storage_access::session_user()
                != Some(uid.parse().map_err(|_| Error::Invalid)?)
        {
            return Err(Error::Denied);
        }
        return supervisor::desktop(uid.parse().map_err(|_| Error::Invalid)?, app_context);
    }
    #[cfg(windows)]
    if knightbus_sdk::ipc::process::privileged()? {
        return supervisor::windows(&args);
    }
    knightbus_sdk::ipc::process::require_unprivileged()?;
    #[cfg(target_os = "macos")]
    if let [mode, state, endpoint] = args.as_slice()
        && mode == "--desktop-worker"
    {
        let listener = Listener::bind(Path::new(endpoint))?;
        supervisor::bound_endpoint(Path::new(endpoint))?;
        let service = std::sync::Arc::new(knightbus_sdk::service::Service::open_desktop(
            Path::new(state),
        )?);
        let signal = service.clone();
        ctrlc::set_handler(move || signal.shutdown()).map_err(|_| Error::Unavailable)?;
        return service.serve(&listener);
    }
    if let [mode, fields @ ..] = args.as_slice()
        && mode == "--desktop"
    {
        use knightbus_sdk::service::{IdentityProtection, Service};
        let (state, endpoint, policy) = match fields {
            [state, endpoint] => (state, endpoint, None),
            [state, endpoint, flag, policy] if flag == "--identity-protection" => {
                let policy = match policy.as_str() {
                    "account" => IdentityProtection::AccountBound,
                    "owner-only" => IdentityProtection::OwnerOnly,
                    _ => return Err(Error::Invalid),
                };
                (state, endpoint, Some(policy))
            }
            _ => return Err(Error::Invalid),
        };
        let listener = Listener::bind(Path::new(endpoint))?;
        supervisor::bound_endpoint(Path::new(endpoint))?;
        let service = std::sync::Arc::new(match policy {
            Some(policy) => Service::open_with_protection(Path::new(state), policy)?,
            None => Service::open(Path::new(state))?,
        });
        let signal = service.clone();
        ctrlc::set_handler(move || signal.shutdown()).map_err(|_| Error::Unavailable)?;
        return service.serve(&listener);
    }
    let [config, endpoint] = args.as_slice() else {
        return Err(Error::Invalid);
    };
    let config = Configuration::read(Path::new(config))?;
    let endpoint = Path::new(endpoint);
    Runtime::validate_endpoint(&config, endpoint)?;
    let listener = Listener::bind(endpoint)?;
    supervisor::bound_endpoint(endpoint)?;
    let runtime = Runtime::start(&config)?;
    let signal_host = runtime.clone();
    ctrlc::set_handler(move || signal_host.shutdown()).map_err(|_| Error::Unavailable)?;
    eprintln!(
        "event=host_started control_version={}",
        knightbus_sdk::core::CONTROL_VERSION
    );
    let result = runtime.serve(&listener);
    eprintln!("event=host_stopped error={:?}", result.as_ref().err());
    result
}
fn main() {
    knightbus_sdk::core::diagnostics::stderr();
    let result = run();
    if let Err(error) = &result {
        eprintln!("event=worker_failed error={error:?}");
    }
    let cleanup = supervisor::retire_worker(result.as_ref().err().copied());
    if let Err(error) = result.and(cleanup) {
        eprintln!(
            "event=host_failed error={error:?}\n{}",
            knightbus_sdk::guidance(error)
        );
        std::process::exit(1);
    }
}
