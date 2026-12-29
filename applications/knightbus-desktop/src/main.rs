#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod capture;
mod companion;
mod computer;
mod shutdown;

use knightbus_sdk::{
    ATTACH_TIMEOUT_MS, CONTROL_POLL_INTERVAL, CONTROL_TIMEOUT_MS, Client,
    core::{self, Command, Reply},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Instant,
};
use tauri::Manager;
#[cfg(not(target_os = "linux"))]
use tauri::{
    Emitter,
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
};

const MAX_ARGUMENTS: usize = 5;
const MAX_ARGUMENT_BYTES: usize = 256;
const MAX_ENDPOINT_BYTES: usize = 4096;
#[cfg(target_os = "macos")]
const SYSTEM_ENDPOINT: &str = knightbus_sdk::SYSTEM_ENDPOINT;

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Request {
    Host(core::host::Request),
    Control(Vec<String>),
}
#[derive(Default)]
struct Link {
    endpoint: String,
    client: Option<Client>,
    last: Option<Instant>,
}
#[derive(Default)]
struct State(Arc<Mutex<Link>>);
fn failure(error: core::Error) -> String {
    format!("{error}: {}", knightbus_sdk::guidance(error))
}

#[cfg(target_os = "macos")]
fn export_failure(error: core::Error, storage: bool) -> String {
    match error {
        core::Error::Denied if storage => concat!(
            "macOS blocked removable-drive access; the device was not shared. ",
            "Check Removable Volumes under System Settings → Privacy & Security → Files & Folders → KnightBus. ",
            "If it is already allowed, quit KnightBus completely and restart its helper from the app."
        ).into(),
        core::Error::Deadline => "Sharing timed out. Refresh local devices before trying again.".into(),
        other => failure(other),
    }
}

fn dispatch(
    link: &mut Link,
    endpoint: &str,
    command: Command,
    timeout: u64,
) -> Result<Value, String> {
    if link.endpoint != endpoint {
        link.client = None;
        link.endpoint = endpoint.to_owned();
    }
    if link.client.is_none() {
        link.client = Some(knightbus_sdk::connect_local(Path::new(endpoint)).map_err(failure)?);
    }
    let result = link
        .client
        .as_mut()
        .ok_or_else(|| failure(core::Error::Unavailable))?
        .request(command, timeout);
    match result {
        Ok(reply) => Ok(present(reply)),
        Err(error) => {
            link.client = None;
            Err(failure(error))
        }
    }
}

// Hold the client lock across pacing and dispatch. Concurrent invocations must
// observe the previous completed request before choosing their send time.
fn with_paced_link<T>(
    state: &Mutex<Link>,
    run: impl FnOnce(&mut Link) -> Result<T, String>,
) -> Result<T, String> {
    let mut link = state.lock().map_err(|_| failure(core::Error::Internal))?;
    if let Some(last) = link.last {
        std::thread::sleep(CONTROL_POLL_INTERVAL.saturating_sub(last.elapsed()));
    }
    let result = run(&mut link);
    link.last = Some(Instant::now());
    result
}

#[tauri::command]
async fn request(
    app: tauri::AppHandle,
    endpoint: String,
    request: Request,
    state: tauri::State<'_, State>,
) -> Result<Value, String> {
    if endpoint.len() > MAX_ENDPOINT_BYTES {
        return Err(failure(core::Error::Invalid));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = app;
    let state = state.0.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let command = match request {
            Request::Host(request) => Command::Host(request),
            Request::Control(args) => {
                if args.len() > MAX_ARGUMENTS || args.iter().any(|s| s.len() > MAX_ARGUMENT_BYTES) {
                    return Err(failure(core::Error::Invalid));
                }
                knightbus_sdk::cli::command(&args).map_err(failure)?
            }
        };
        let timeout = if matches!(command, Command::Attach(_)) {
            ATTACH_TIMEOUT_MS
        } else {
            CONTROL_TIMEOUT_MS
        };
        #[cfg(target_os = "macos")]
        if endpoint == SYSTEM_ENDPOINT
            && matches!(command, Command::Host(core::host::Request::Export { .. }))
        {
            capture::prepare(
                app.path().app_data_dir().map_err(|e| e.to_string())?,
                endpoint.clone(),
            )?;
            // Helper migration replaces the socket; discard the previous metadata link.
            state
                .lock()
                .map_err(|_| failure(core::Error::Internal))?
                .client = None;
            let storage = matches!(
                command,
                Command::Host(core::host::Request::Export {
                    storage_unmounted: true,
                    ..
                })
            );
            let mut client =
                knightbus_sdk::Client::connect_system(Path::new(&endpoint)).map_err(failure)?;
            return client
                .request_export(command)
                .map(present)
                .map_err(|error| export_failure(error, storage));
        }
        dispatch_request(&state, &endpoint, command, timeout)
    })
    .await
    .map_err(|_| failure(core::Error::Internal))?
}
// Network setup and native lifecycle calls use separate IPC clients so a slow
// operation cannot hold the metadata link needed for live status observations.
fn dispatch_request(
    state: &Mutex<Link>,
    endpoint: &str,
    command: Command,
    timeout: u64,
) -> Result<Value, String> {
    if matches!(
        command,
        Command::Attach(_)
            | Command::Host(
                core::host::Request::CheckImport { .. }
                    | core::host::Request::Discover
                    | core::host::Request::Browse
                    | core::host::Request::Export { .. }
                    | core::host::Request::Clear
            )
    ) {
        let mut client = knightbus_sdk::connect_local(Path::new(endpoint)).map_err(failure)?;
        let reply = if matches!(command, Command::Host(core::host::Request::Clear)) {
            client.clear_idle(timeout).map(|()| Reply::Done)
        } else {
            client.request(command, timeout)
        };
        return reply.map(present).map_err(failure);
    }
    with_paced_link(state, |link| dispatch(link, endpoint, command, timeout))
}
fn key(key: core::DeviceKey) -> Value {
    json!({"id":key.id.0.to_string(),"generation":key.generation.to_string()})
}
fn session(id: core::SessionId) -> Value {
    json!({"epoch":id.epoch.to_string(),"serial":id.serial.to_string()})
}
fn present(reply: Reply) -> Value {
    match reply {
        Reply::Version(version) => json!({"buildVersion":version}),
        Reply::Host(value) => json!({"host":value}),
        Reply::Devices(devices) => {
            let devices: Vec<_> = devices
                .iter()
                .map(|d| {
                    json!({
                        "key": key(d.key), "name": d.name, "busy": d.busy,
                        "shared": d.shared, "vendor": d.vendor, "product": d.product,
                        "speed": d.speed, "class": d.class,
                    })
                })
                .collect();
            json!({"devices": devices})
        }
        Reply::Inspection(device) => json!({
            "text":knightbus_sdk::cli::format_reply(&Reply::Inspection(device.clone())),
            "storage":device.configurations.iter().flat_map(|c| &c.interfaces).any(|i| i.class.class == core::topology::CLASS_MASS_STORAGE),
            "speed":device.wire.speed,
        }),
        Reply::Sessions(ids) => {
            json!({"sessions":ids.into_iter().map(session).collect::<Vec<_>>()})
        }
        Reply::Session(s) => {
            json!({"session": {
                "id": session(s.id), "peer": fingerprint(s.peer),
                "state": format!("{:?}", s.state), "error": s.error.map(failure),
                "devices": s.devices.into_iter().map(key).collect::<Vec<_>>(),
            }})
        }
        Reply::Peers(peers) => {
            json!({"peers":peers.into_iter().map(fingerprint).collect::<Vec<_>>()})
        }
        Reply::Info { version, epoch, .. } => {
            json!({
                "version": version, "epoch": epoch.to_string(),
                "build": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            })
        }
        other => json!({"text":knightbus_sdk::cli::format_reply(&other)}),
    }
}
fn fingerprint(peer: core::PeerId) -> String {
    knightbus_sdk::service::hex(&peer.0)
}
#[tauri::command]
async fn defaults(app: tauri::AppHandle) -> Result<Value, String> {
    let directory = app.path().app_data_dir().map_err(|e| e.to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        let endpoint =
            knightbus_sdk::service_endpoint().unwrap_or_else(|_| companion::endpoint(&directory));
        json!({
            "version": core::VERSION,
            "platform": std::env::consts::OS,
            "endpoint": endpoint,
            "name": computer::name(),
            "address": computer::address(),
        })
    })
    .await
    .map_err(|e| e.to_string())
}
fn main() {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("KnightBus {}", core::VERSION);
        return;
    }
    knightbus_sdk::core::diagnostics::stderr();
    #[cfg(target_os = "macos")]
    if let Err(error) = knightbus_sdk::macos::IdentityTransfer::cleanup_stale() {
        eprintln!("Installation snapshot cleanup failed: {error}");
    }
    let builder = tauri::Builder::default()
        .manage(State::default())
        .manage(companion::Launcher::default())
        .invoke_handler(tauri::generate_handler![
            request,
            defaults,
            companion::start_service,
            shutdown::quit_service,
            capture::enable_capture
        ]);
    #[cfg(not(target_os = "linux"))]
    let builder = builder
        .setup(|app| {
            let show = MenuItem::with_id(app, "show", "Open KnightBus", true, None::<&str>)?;
            let quit = MenuItem::with_id(
                app,
                "quit",
                "Quit UI (sharing continues)",
                true,
                None::<&str>,
            )?;
            let stop = MenuItem::with_id(app, "stop", "Quit KnightBus…", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &quit, &stop])?;
            let image = app
                .default_window_icon()
                .cloned()
                .ok_or("Missing application icon")?;
            TrayIconBuilder::new()
                .icon(image)
                .tooltip("KnightBus — USB sharing")
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                    "quit" => app.exit(0),
                    "stop" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                        let _ = app.emit("quit-requested", ());
                    }
                    _ => {}
                })
                .build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        });
    builder
        .run(tauri::generate_context!())
        .expect("Could not start KnightBus desktop");
}

#[cfg(test)]
mod pacing_tests {
    use super::*;
    #[test]
    fn candidate_authentication_does_not_block_metadata_dispatch() {
        use knightbus_sdk::ipc::{
            local::{Cancellation, Listener},
            private::Directory,
        };
        use std::{path::PathBuf, sync::mpsc, time::Duration};
        const TEST_TIMEOUT: Duration = Duration::from_secs(3);
        const METADATA_WINDOW: Duration = Duration::from_millis(750);
        let nonce = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(format!("kb-ui-{nonce}"));
        Directory::open(&root).unwrap();
        #[cfg(unix)]
        let endpoint: PathBuf = root.join("ipc");
        #[cfg(windows)]
        let endpoint = PathBuf::from(format!(r"\\.\pipe\kb-ui-{nonce}"));
        let listener = Listener::bind(&endpoint).unwrap();
        let endpoint = endpoint.to_str().unwrap();
        let state = Mutex::new(Link::default());
        let cancellation = Cancellation::default();
        let (started, receiving) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let released = Mutex::new(released);
        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                std::thread::scope(|scope| {
                    for _ in 0..2 {
                        let deadline = Instant::now() + TEST_TIMEOUT;
                        let connection = loop {
                            assert!(Instant::now() < deadline);
                            if let Some(connection) = listener.accept().unwrap() {
                                break connection;
                            }
                        };
                        scope.spawn(|| {
                            let _ = connection.serve(&cancellation, |_, command, _| {
                                Ok(match command {
                                    Command::Info => Reply::Info {
                                        epoch: 1,
                                        now: 0,
                                        version: core::CONTROL_VERSION,
                                    },
                                    Command::Host(core::host::Request::CheckImport { .. }) => {
                                        started.send(()).unwrap();
                                        released
                                            .lock()
                                            .unwrap()
                                            .recv_timeout(TEST_TIMEOUT)
                                            .unwrap();
                                        Reply::Done
                                    }
                                    _ => panic!("unexpected fixture command"),
                                })
                            });
                        });
                    }
                });
            });
            let authentication = scope.spawn(|| {
                dispatch_request(
                    &state,
                    endpoint,
                    Command::Host(core::host::Request::CheckImport {
                        fingerprint: "a".repeat(64),
                        usb: "192.0.2.1:3337".into(),
                        control: "192.0.2.1:3338".into(),
                    }),
                    CONTROL_TIMEOUT_MS,
                )
            });
            receiving.recv_timeout(TEST_TIMEOUT).unwrap();
            let (completed, result) = mpsc::channel();
            let metadata_state = &state;
            scope.spawn(move || {
                completed
                    .send(dispatch_request(
                        metadata_state,
                        endpoint,
                        Command::Info,
                        CONTROL_TIMEOUT_MS,
                    ))
                    .unwrap();
            });
            let metadata = result.recv_timeout(METADATA_WINDOW);
            release.send(()).unwrap();
            assert!(authentication.join().unwrap().is_ok());
            cancellation.cancel();
            server.join().unwrap();
            assert!(metadata.unwrap().is_ok());
        });
        drop(listener);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn concurrent_metadata_requests_keep_the_dispatch_interval() {
        const CLIENTS: usize = 4;
        let state = Arc::new(Mutex::new(Link::default()));
        let barrier = Arc::new(std::sync::Barrier::new(CLIENTS));
        let sends = Arc::new(Mutex::new(Vec::new()));
        let workers: Vec<_> = (0..CLIENTS)
            .map(|_| {
                let state = state.clone();
                let barrier = barrier.clone();
                let sends = sends.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    with_paced_link(&state, |_| {
                        sends.lock().unwrap().push(Instant::now());
                        Ok(())
                    })
                    .unwrap();
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        let sends = sends.lock().unwrap();
        assert_eq!(sends.len(), CLIENTS);
        assert!(
            sends
                .windows(2)
                .all(|pair| pair[1].duration_since(pair[0]) >= CONTROL_POLL_INTERVAL)
        );
    }
}
