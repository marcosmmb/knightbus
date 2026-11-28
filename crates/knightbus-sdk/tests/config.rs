//! Consent and selection inputs must fail closed before opening USB or sockets.
use knightbus_sdk::{
    config::{Configuration, Role},
    core::*,
};
#[test]
fn strict_configuration_requires_explicit_capture_and_separates_pairing_from_grants() {
    let state = std::env::temp_dir();
    let text = format!(
        "role=exporter\nstate={}\nusb=127.0.0.1:3240\ncontrol=127.0.0.1:3241\nregistry=0x12\ncapture=true\n",
        state.display()
    );
    let config = Configuration::parse(&text).unwrap();
    assert!(
        matches!(config.role, Role::Exporter { registry: 18, grants, .. } if grants.is_empty())
    );
    for invalid in [
        text.replace("capture=true", "capture=false"),
        text.replace("capture=true", ""),
        format!("{text}capture=true\n"),
        format!("{text}typo=true\n"),
        text.replace("registry=0x12", "registry=0"),
    ] {
        assert!(Configuration::parse(&invalid).is_err());
    }
    let with_peer = format!("{text}grant={}\n", "01".repeat(32));
    assert!(Configuration::parse(&with_peer).is_ok());
    assert!(Configuration::parse(&format!("{with_peer}grant={}\n", "01".repeat(32))).is_err());
    assert!(matches!(
        Configuration::parse(&"a".repeat(16_385)),
        Err(Error::Exhausted)
    ));
}
#[test]
fn command_parser_keeps_generations_and_epoch_tokens_exact() {
    let args = ["detach", "18446744073709551615", "0x10"].map(str::to_owned);
    assert_eq!(
        knightbus_sdk::cli::command(&args),
        Ok(Command::Detach(SessionId {
            epoch: u64::MAX,
            serial: 16
        }))
    );
    let bad = ["share", "1", "1", "01"].map(str::to_owned);
    assert_eq!(knightbus_sdk::cli::command(&bad), Err(Error::Invalid));
}

#[cfg(unix)]
#[test]
fn configuration_reads_reject_writable_files_symlinks_and_special_files() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = std::env::temp_dir().join(format!(
        "kb-config-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&root).unwrap();
    let path = root.join("config");
    let text = format!(
        "role=exporter\nstate={}\nusb=127.0.0.1:3240\ncontrol=127.0.0.1:3241\nregistry=18\ncapture=true\n",
        root.display()
    );
    std::fs::write(&path, text).unwrap();
    for mode in [0o600, 0o644] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(Configuration::read(&path).is_ok());
    }
    for mode in [0o620, 0o602] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(matches!(Configuration::read(&path), Err(Error::Denied)));
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = root.join("link");
    symlink(&path, &link).unwrap();
    assert!(Configuration::read(&link).is_err());
    assert!(matches!(Configuration::read(&root), Err(Error::Denied)));
    let fifo = root.join("fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    assert!(matches!(Configuration::read(&fifo), Err(Error::Denied)));
    assert!(matches!(
        Configuration::read(&root.join("absent")),
        Err(Error::NotFound)
    ));
    std::fs::remove_dir_all(root).unwrap();
}
