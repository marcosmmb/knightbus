use super::*;
use crate::runtime::{ADMIN, Managed};
use std::sync::{Arc, mpsc};

const TIMEOUT: Duration = Duration::from_secs(3);
const BLOCKED_WINDOW: Duration = Duration::from_millis(100);
const DEVICE: DeviceKey = DeviceKey {
    id: DeviceId(10),
    generation: 1,
};

struct Gate {
    command: Command,
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}
struct Host {
    gate: Mutex<Option<Gate>>,
    events: Mutex<Vec<&'static str>>,
}
impl Managed for Host {
    fn execute(&self, _: Caller, command: Command, _: u64) -> Result<Reply> {
        let gate = {
            let mut gate = self.gate.lock().unwrap();
            if gate.as_ref().is_some_and(|g| g.command == command) {
                gate.take()
            } else {
                None
            }
        };
        if let Some(gate) = gate {
            gate.entered.send(()).unwrap();
            gate.release.recv_timeout(TIMEOUT).unwrap();
        }
        match command {
            Command::Info => Ok(Reply::Info {
                version: CONTROL_VERSION,
                epoch: 1,
                now: 0,
            }),
            Command::Sessions => Ok(Reply::Sessions(vec![])),
            Command::Authorize { .. } => {
                self.events.lock().unwrap().push("grant");
                Ok(Reply::Done)
            }
            Command::Attach(_) => {
                self.events.lock().unwrap().push("attach");
                Ok(Reply::Done)
            }
            _ => Err(Error::Unsupported),
        }
    }
    fn revoke(&self, _: PeerId) -> Result<()> {
        self.events.lock().unwrap().push("revoke");
        Ok(())
    }
    fn shutdown(&self) {
        self.events.lock().unwrap().push("shutdown");
    }
}
struct Fixture {
    service: Arc<Service>,
    host: Arc<Host>,
    peer: PeerId,
    root: PathBuf,
}
impl Fixture {
    fn new(command: Command) -> (Self, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let root = std::env::temp_dir().join(format!(
            "kb-service-race-{}-{}",
            std::process::id(),
            security::epoch().unwrap()
        ));
        let service = Arc::new(Service::open(&root).unwrap());
        let identity = security::Identity::generate().unwrap();
        let peer = identity.peer();
        Store::open(&root)
            .unwrap()
            .pair(identity.certificate().to_vec(), peer)
            .unwrap();
        let (entered, receiver) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let host = Arc::new(Host {
            gate: Mutex::new(Some(Gate {
                command,
                entered,
                release: wait,
            })),
            events: Mutex::new(vec![]),
        });
        *service.selected.lock().unwrap() = Some(Selection {
            runtime: Runtime::spawn(host.clone(), || Ok(())).unwrap(),
            config: Configuration {
                state: root.clone(),
                role: Role::Importer { peer },
                usb: "127.0.0.1:3337".parse().unwrap(),
                control: "127.0.0.1:3338".parse().unwrap(),
                mdns_name: None,
            },
        });
        (
            Self {
                service,
                host,
                peer,
                root,
            },
            receiver,
            release,
        )
    }
    fn grant(&self) -> Command {
        Command::Authorize {
            device: DEVICE,
            peer: self.peer,
            allow: true,
        }
    }
    fn revoke(&self) -> Command {
        Command::Host(host::Request::Revoke {
            fingerprint: security::display_fingerprint(self.peer),
        })
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.service.selected.lock().unwrap().take();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn revoke_waits_for_grant_dispatch_and_queries_remain_responsive() {
    let (fixture, entered, release) = Fixture::new(Command::Sessions);
    fixture.host.gate.lock().unwrap().as_mut().unwrap().command = fixture.grant();
    let grant = fixture.grant();
    let service = fixture.service.clone();
    let granting = std::thread::spawn(move || service.execute(ADMIN, grant, u64::MAX));
    entered.recv_timeout(TIMEOUT).unwrap();
    let service = fixture.service.clone();
    let revoke = fixture.revoke();
    let (started, starting) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let revoking = std::thread::spawn(move || {
        started.send(()).unwrap();
        let result = service.execute(ADMIN, revoke, u64::MAX);
        done.send(()).unwrap();
        result
    });
    starting.recv_timeout(TIMEOUT).unwrap();
    let blocked = finished.recv_timeout(BLOCKED_WINDOW).is_err();
    let query = fixture.service.execute(ADMIN, Command::Sessions, u64::MAX);
    release.send(()).unwrap();
    assert_eq!(granting.join().unwrap(), Ok(Reply::Done));
    assert_eq!(revoking.join().unwrap(), Ok(Reply::Done));
    assert!(blocked, "revocation overtook an admitted grant");
    assert_eq!(query, Ok(Reply::Sessions(vec![])));
    assert_eq!(*fixture.host.events.lock().unwrap(), ["grant", "revoke"]);
    assert_eq!(
        fixture.service.execute(ADMIN, fixture.grant(), u64::MAX),
        Err(Error::Denied)
    );
}

#[test]
fn attachment_waits_for_clear_and_cannot_enter_the_old_runtime() {
    let (fixture, entered, release) = Fixture::new(Command::Sessions);
    let service = fixture.service.clone();
    let clearing = std::thread::spawn(move || {
        service.execute(ADMIN, Command::Host(host::Request::Clear), u64::MAX)
    });
    entered.recv_timeout(TIMEOUT).unwrap();
    let service = fixture.service.clone();
    let (started, starting) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let attaching = std::thread::spawn(move || {
        started.send(()).unwrap();
        let result = service.execute(ADMIN, Command::Attach(vec![DEVICE]), u64::MAX);
        done.send(()).unwrap();
        result
    });
    starting.recv_timeout(TIMEOUT).unwrap();
    let blocked = finished.recv_timeout(BLOCKED_WINDOW).is_err();
    release.send(()).unwrap();
    assert_eq!(clearing.join().unwrap(), Ok(Reply::Done));
    assert_eq!(attaching.join().unwrap(), Err(Error::State));
    assert!(
        blocked,
        "attachment entered a runtime while it was being cleared"
    );
    assert!(!fixture.host.events.lock().unwrap().contains(&"attach"));
    assert!(fixture.service.selected.lock().unwrap().is_none());
}

#[test]
fn unpaired_application_grants_are_denied_before_runtime_dispatch() {
    let (fixture, _, _) = Fixture::new(Command::Sessions);
    let unpaired = PeerId([42; 32]);
    for command in [
        Command::LeaseGrant {
            device: DEVICE,
            peer: unpaired,
            token: 1,
            ttl_ms: 100,
        },
        Command::RenewGrant {
            device: DEVICE,
            peer: unpaired,
            token: 1,
            ttl_ms: 100,
        },
    ] {
        assert_eq!(
            fixture.service.execute(ADMIN, command, u64::MAX),
            Err(Error::Denied)
        );
    }
    assert!(fixture.host.events.lock().unwrap().is_empty());
}
