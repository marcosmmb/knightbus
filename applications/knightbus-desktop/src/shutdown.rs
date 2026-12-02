//! Graceful shutdown keeps the app open until the daemon process has exited.
use knightbus_sdk::{
    CONTROL_TIMEOUT_MS,
    core::{self, Command, Reply},
};
use std::{path::Path, process::Command as Process, time::Duration};
static STOPPING: std::sync::Mutex<Option<(std::path::PathBuf, u32)>> = std::sync::Mutex::new(None);
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(unix)]
const STOP_POLL: Duration = Duration::from_millis(200);

#[cfg(target_os = "macos")]
pub(crate) fn finish_pending(endpoint: &Path) -> Result<(), String> {
    let mut stopping = STOPPING
        .lock()
        .map_err(|_| "Service shutdown lock failed.")?;
    if let Some((previous, pid)) = stopping.as_ref() {
        if previous != endpoint {
            return Err("A different service is still stopping.".into());
        }
        resume_shutdown(endpoint, *pid, wait_stopped)?;
        *stopping = None;
    }
    Ok(())
}

pub(crate) fn stop(endpoint: &Path) -> Result<(), String> {
    let mut stopping = STOPPING
        .lock()
        .map_err(|_| "Service shutdown lock failed.")?;
    stop_inner(endpoint, &mut stopping, wait_stopped)
}
fn stop_inner(
    endpoint: &Path,
    stopping: &mut Option<(std::path::PathBuf, u32)>,
    wait: impl Fn(u32) -> Result<(), String>,
) -> Result<(), String> {
    if let Some((previous, pid)) = stopping.as_ref() {
        if previous != endpoint {
            return Err("Wait for the previous service to finish stopping.".into());
        }
        resume_shutdown(endpoint, *pid, wait)?;
        *stopping = None;
        return Ok(());
    }
    let mut client = knightbus_sdk::connect_local(endpoint).map_err(super::failure)?;
    let Reply::Host(core::host::Reply::Status(status)) = client
        .request(
            Command::Host(core::host::Request::Status),
            CONTROL_TIMEOUT_MS,
        )
        .map_err(super::failure)?
    else {
        return Err(
            "The service does not support full shutdown. Update the app and service.".into(),
        );
    };
    if status.process_id == 0 || status.process_id == std::process::id() {
        return Err("Update the service before using Quit KnightBus.".into());
    }
    // A lost reply can follow a committed shutdown. Keep the process to wait
    // for even on IPC failure, so recovery cannot launch a competing service.
    *stopping = Some((endpoint.to_owned(), status.process_id));
    client
        .request(Command::Shutdown, CONTROL_TIMEOUT_MS)
        .map_err(super::failure)?;
    drop(client);
    wait(status.process_id)?;
    *stopping = None;
    Ok(())
}
// An ambiguous first request may never have reached the service. On an explicit
// retry, only the originally selected process may receive another Shutdown.
// Reconnection failure can also mean shutdown succeeded; process exit remains
// the authoritative completion condition in either case.
fn resume_shutdown(
    endpoint: &Path,
    pid: u32,
    wait: impl Fn(u32) -> Result<(), String>,
) -> Result<(), String> {
    if let Ok(mut client) = knightbus_sdk::connect_local(endpoint)
        && let Ok(Reply::Host(core::host::Reply::Status(status))) = client.request(
            Command::Host(core::host::Request::Status),
            CONTROL_TIMEOUT_MS,
        )
        && status.process_id == pid
    {
        let _ = client.request(Command::Shutdown, CONTROL_TIMEOUT_MS);
    }
    wait(pid)
}

fn wait_stopped(pid: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        let deadline = std::time::Instant::now() + STOP_TIMEOUT;
        loop {
            // Read process state without interrupting native cleanup.
            let result = Process::new("/bin/ps")
                .args(["-p", &pid.to_string(), "-o", "stat="])
                .output()
                .map_err(|e| e.to_string())?;
            let state = String::from_utf8_lossy(&result.stdout);
            if !result.status.success() || state.trim_start().starts_with('Z') {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(STOP_POLL);
        }
    }
    #[cfg(windows)]
    {
        wait_windows_process(pid, STOP_TIMEOUT)
    }
    #[cfg(unix)]
    Err("The service is still releasing USB devices. KnightBus stayed open; wait for cleanup, then quit again.".into())
}
#[cfg(windows)]
fn wait_windows_process(pid: u32, timeout: Duration) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const WAIT_TIMED_OUT: i32 = 2;
    const WAIT_FAILED: i32 = 3;
    // Get-Process/Wait-Process can leave PowerShell's exit status at failure when
    // the process has already exited. Use explicit results and a process handle.
    let script = format!(
        r#"
$ErrorActionPreference='Stop'
try {{ $process=[Diagnostics.Process]::GetProcessById({pid}) }}
catch [ArgumentException] {{ exit 0 }}
catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit {WAIT_FAILED} }}
try {{
 if ($process.WaitForExit({timeout_ms})) {{ exit 0 }}
 exit {WAIT_TIMED_OUT}
}} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit {WAIT_FAILED} }}
finally {{ $process.Dispose() }}
"#,
        timeout_ms = timeout.as_millis()
    );
    let result = Process::new(crate::companion::powershell()?)
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Could not check whether the service stopped: {e}"))?;
    match result.status.code() {
        Some(0) => Ok(()),
        Some(WAIT_TIMED_OUT) => Err("The service is still releasing USB devices. KnightBus stayed open; wait for cleanup, then quit again.".into()),
        _ => Err(format!("Could not check whether the service stopped: {}", String::from_utf8_lossy(&result.stderr).trim())),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SHORT_WAIT: Duration = Duration::from_millis(100);
    const CHILD_SLEEP_SECONDS: u64 = 60;
    fn child(script: &str) -> std::process::Child {
        Process::new(crate::companion::powershell().unwrap())
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap()
    }
    #[test]
    fn exited_service_and_repeated_quit_checks_succeed() {
        let mut service = child("exit 0");
        let pid = service.id();
        service.wait().unwrap();
        assert_eq!(wait_windows_process(pid, SHORT_WAIT), Ok(()));
        assert_eq!(wait_windows_process(pid, SHORT_WAIT), Ok(()));
    }
    #[test]
    fn waits_for_a_live_process_and_reports_a_real_timeout() {
        let mut exiting = child("exit 0");
        assert_eq!(wait_windows_process(exiting.id(), STOP_TIMEOUT), Ok(()));
        exiting.wait().unwrap();
        let mut running = child(&format!("Start-Sleep -Seconds {CHILD_SLEEP_SECONDS}"));
        let result = wait_windows_process(running.id(), SHORT_WAIT);
        // Only this test's child is terminated, never an actual service.
        running.kill().unwrap();
        running.wait().unwrap();
        assert!(result.unwrap_err().contains("still releasing USB devices"));
    }
}

#[tauri::command]
pub async fn quit_service(app: tauri::AppHandle, endpoint: String) -> Result<(), String> {
    if endpoint.len() > super::MAX_ENDPOINT_BYTES {
        return Err(super::failure(core::Error::Invalid));
    }
    tauri::async_runtime::spawn_blocking(move || stop(Path::new(&endpoint)))
        .await
        .map_err(|e| e.to_string())??;
    app.exit(0);
    Ok(())
}

#[cfg(test)]
mod retry_tests {
    use super::*;
    use knightbus_sdk::{
        ipc,
        service::{IdentityProtection, Service},
    };
    use std::{
        path::PathBuf,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Instant, SystemTime, UNIX_EPOCH},
    };
    const ORIGINAL_PID: u32 = u32::MAX - 1;
    const REPLACEMENT_PID: u32 = ORIGINAL_PID - 1;
    const ACCEPT_TIMEOUT: Duration = Duration::from_secs(3);

    #[test]
    fn explicit_shutdown_retry_targets_only_the_original_service() {
        for replaced in [false, true] {
            let nonce = format!(
                "{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let root = std::env::temp_dir().join(format!("kb-stop-{nonce}"));
            ipc::private::Directory::open(&root).unwrap();
            #[cfg(unix)]
            let endpoint = root.join("ipc");
            #[cfg(windows)]
            let endpoint = PathBuf::from(format!(r"\\.\pipe\kb-stop-{nonce}"));
            let service = Service::open_with_protection(
                &root.join("identity"),
                IdentityProtection::OwnerOnly,
            )
            .unwrap();
            let caller = core::Caller {
                peer: core::PeerId([0; core::PEER_ID_BYTES]),
                administrator: true,
            };
            let Reply::Host(core::host::Reply::Status(mut status)) = service
                .execute(caller, Command::Host(core::host::Request::Status), u64::MAX)
                .unwrap()
            else {
                panic!()
            };
            status.process_id = ORIGINAL_PID;
            let listener = ipc::local::Listener::bind(&endpoint).unwrap();
            let shutdowns = Arc::new(AtomicUsize::new(0));
            let observed = shutdowns.clone();
            let worker = std::thread::spawn(move || {
                for connection_index in 0..2 {
                    let deadline = Instant::now() + ACCEPT_TIMEOUT;
                    let connection = loop {
                        if let Some(connection) = listener.accept().unwrap() {
                            break connection;
                        }
                        assert!(Instant::now() < deadline);
                    };
                    let mut status = status.clone();
                    if replaced && connection_index == 1 {
                        status.process_id = REPLACEMENT_PID;
                    }
                    let _ =
                        connection.serve(&ipc::local::Cancellation::default(), |_, command, _| {
                            match command {
                                Command::Info => Ok(Reply::Info {
                                    epoch: 1,
                                    now: 0,
                                    version: core::CONTROL_VERSION,
                                }),
                                Command::Host(core::host::Request::Status) => {
                                    Ok(Reply::Host(core::host::Reply::Status(status.clone())))
                                }
                                Command::Shutdown => {
                                    observed.fetch_add(1, Ordering::SeqCst);
                                    if connection_index == 0 {
                                        Err(core::Error::Unavailable)
                                    } else {
                                        assert!(
                                            !replaced,
                                            "replacement process must not be stopped"
                                        );
                                        Ok(Reply::Done)
                                    }
                                }
                                _ => panic!("unexpected command"),
                            }
                        });
                }
            });
            let mut stopping = None;
            assert!(
                stop_inner(&endpoint, &mut stopping, |_| panic!(
                    "failed delivery has not confirmed exit"
                ))
                .is_err()
            );
            assert_eq!(stopping, Some((endpoint.clone(), ORIGINAL_PID)));
            assert_eq!(shutdowns.load(Ordering::SeqCst), 1);
            stop_inner(&endpoint, &mut stopping, |pid| {
                assert_eq!(pid, ORIGINAL_PID);
                assert_eq!(
                    shutdowns.load(Ordering::SeqCst),
                    if replaced { 1 } else { 2 }
                );
                Ok(())
            })
            .unwrap();
            assert!(stopping.is_none());
            worker.join().unwrap();
            drop(service);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn pending_shutdown_keeps_ownership_until_process_exit_even_without_an_endpoint() {
        let endpoint = PathBuf::from(if cfg!(windows) {
            r"\\.\pipe\kb-absent-stop-test"
        } else {
            "/nonexistent/knightbus-stop-test"
        });
        let mut stopping = Some((endpoint.clone(), ORIGINAL_PID));
        assert!(stop_inner(&endpoint, &mut stopping, |_| Err("still running".into())).is_err());
        assert!(stopping.is_some());
        stop_inner(&endpoint, &mut stopping, |pid| {
            assert_eq!(pid, ORIGINAL_PID);
            Ok(())
        })
        .unwrap();
        assert!(stopping.is_none());
    }
}
