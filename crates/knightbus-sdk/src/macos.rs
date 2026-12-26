//! Fixed installation paths for the macOS privileged helper.
//!
//! These locations are protected by the root installer. They must not come from
//! an unprivileged caller's environment or preferences. Legacy launchd paths are
//! retained only to recognize and migrate older installations.

/// Root-owned directory containing the installed helper executables.
pub const PROGRAM_DIR: &str = "/Library/Application Support/KnightBus";
/// Installed daemon executable; it is not setuid.
pub const DAEMON_FILE: &str = "/Library/Application Support/KnightBus/knightbusd";
/// Restricted setuid launcher invoked directly by the desktop app.
pub const LAUNCHER_FILE: &str = "/Library/Application Support/KnightBus/knightbus-launcher";
/// Private root-owned service state directory.
pub const STATE_DIR: &str = "/var/db/knightbus";
/// Persistent identity and paired computers.
pub const IDENTITY_DIR: &str = "/var/db/knightbus/identity";
/// Installing account's UID, checked by the launcher before starting the daemon.
pub const OWNER_FILE: &str = "/var/db/knightbus/desktop-user";
/// Private service log.
pub const LOG_FILE: &str = "/var/db/knightbus/service.log";
/// Volatile directory recreated by the helper after a reboot.
pub const ENDPOINT_DIR: &str = "/var/run/knightbus";
/// Authenticated local control socket.
pub const CONTROL_ENDPOINT: &str = knightbus_platform::application::MAC_ENDPOINT;
/// Previous launchd registration, removed during migration to the app launcher.
pub const LEGACY_LAUNCHD_PLIST: &str = "/Library/LaunchDaemons/io.knightbus.daemon.plist";
/// System-domain label used to stop the previous launchd service.
pub const LEGACY_LAUNCHD_LABEL: &str = "system/io.knightbus.daemon";
/// Signing identifiers shared with the product packager.
pub const DAEMON_IDENTIFIER: &str = "io.knightbus.daemon";
/// Signing identifier of the restricted launcher.
pub const LAUNCHER_IDENTIFIER: &str = "io.knightbus.launcher";

/// The expected executable role, independent of its temporary filename.
#[derive(Clone, Copy)]
pub enum Helper {
    /// Network service executable.
    Daemon,
    /// Restricted setuid launcher.
    Launcher,
}
impl Helper {
    /// Identifier assigned explicitly during packaging.
    pub fn identifier(self) -> &'static str {
        match self {
            Self::Daemon => DAEMON_IDENTIFIER,
            Self::Launcher => LAUNCHER_IDENTIFIER,
        }
    }
}

#[cfg(target_os = "macos")]
mod transfer;
#[cfg(target_os = "macos")]
pub use transfer::{IdentityTransfer, TransferSource};

/// Literal `codesign -R` argument pinned when the applications were built.
/// Unsigned development builds cannot install or execute privileged helpers.
#[cfg(target_os = "macos")]
pub fn helper_requirement(helper: Helper) -> crate::core::Result<String> {
    requirement(option_env!("KNIGHTBUS_TEAM_ID").unwrap_or_default(), helper)
}

#[cfg(target_os = "macos")]
fn requirement(team: &str, helper: Helper) -> crate::core::Result<String> {
    use crate::core::Error;
    const TEAM_ID_LENGTH: usize = 10;
    if team.len() != TEAM_ID_LENGTH
        || !team
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err(Error::Denied);
    }
    // Without the leading '=', codesign treats this argument as a filename.
    Ok(format!(
        "=anchor apple generic and certificate leaf[subject.OU] = \"{team}\" and identifier \"{}\"",
        helper.identifier()
    ))
}

/// Verify a release helper against the Team ID pinned when the applications were built.
#[cfg(target_os = "macos")]
pub fn verify_helper(path: &std::path::Path, helper: Helper) -> crate::core::Result<()> {
    use crate::core::Error;
    let requirement = helper_requirement(helper)?;
    let status = std::process::Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--strict",
            "--all-architectures",
            "-R",
            &requirement,
        ])
        .arg(path)
        .status()
        .map_err(|_| Error::Unavailable)?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::Denied)
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn helper_roles_require_distinct_identifiers_and_a_valid_team() {
        let daemon = requirement("AAAAAAAAAA", Helper::Daemon).unwrap();
        let launcher = requirement("AAAAAAAAAA", Helper::Launcher).unwrap();
        assert!(daemon.contains(&format!("identifier \"{DAEMON_IDENTIFIER}\"")));
        assert!(launcher.contains(&format!("identifier \"{LAUNCHER_IDENTIFIER}\"")));
        assert_ne!(daemon, launcher);
        for team in ["", "aaaaaaaaaa", "AAAAAAAAA\"", "AAAAAAAAAAA"] {
            assert!(requirement(team, Helper::Daemon).is_err());
        }
    }
}

#[cfg(target_os = "macos")]
mod installation;
#[cfg(target_os = "macos")]
pub use installation::installation_command;
