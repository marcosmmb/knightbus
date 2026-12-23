//! Shared signed-helper staging for terminal and desktop installation.
use super::Helper;
use std::path::Path;

fn shell_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Prepare root-private staging and signature verification before helper execution.
pub fn installation_command(daemon: &Path, arguments: &[String]) -> crate::core::Result<String> {
    let daemon_requirement = super::helper_requirement(Helper::Daemon)?;
    let launcher_requirement = super::helper_requirement(Helper::Launcher)?;
    Ok(staged_command(
        daemon,
        arguments,
        &daemon_requirement,
        &launcher_requirement,
    ))
}

fn staged_command(
    daemon: &Path,
    arguments: &[String],
    daemon_requirement: &str,
    launcher_requirement: &str,
) -> String {
    // The app bundle is user-writable, including while the authorization prompt
    // is open. Root copies first, then verifies and executes inside a private
    // directory that the installing account cannot replace or modify.
    let launcher = shell_literal(
        &daemon
            .with_file_name("knightbus-launcher")
            .to_string_lossy(),
    );
    let daemon = shell_literal(&daemon.to_string_lossy());
    let daemon_requirement = shell_literal(daemon_requirement);
    let launcher_requirement = shell_literal(launcher_requirement);
    let arguments = arguments
        .iter()
        .map(|arg| shell_literal(arg))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "set -eu\n\
         stage=$(/usr/bin/mktemp -d /private/tmp/knightbus-install.XXXXXXXX)\n\
         trap '/bin/rm -rf \"$stage\"' EXIT\n\
         /bin/chmod 700 \"$stage\"\n\
         /bin/cp {daemon} \"$stage/knightbusd\"\n\
         /bin/cp {launcher} \"$stage/knightbus-launcher\"\n\
         /bin/chmod 500 \"$stage/knightbusd\" \"$stage/knightbus-launcher\"\n\
         /usr/bin/codesign --verify --strict --all-architectures -R {daemon_requirement} \"$stage/knightbusd\"\n\
         /usr/bin/codesign --verify --strict --all-architectures -R {launcher_requirement} \"$stage/knightbus-launcher\"\n\
         \"$stage/knightbusd\" {arguments}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command as Process;
    #[test]
    fn administrator_command_quotes_apostrophes_and_shell_syntax() {
        assert_eq!(shell_literal("a'b$(touch nope)"), "'a'\\''b$(touch nope)'");
    }

    #[test]
    fn staged_helper_is_not_executed_when_its_signature_is_rejected() {
        let root = std::env::temp_dir().join(format!(
            "kb-install-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        // Exercise quoting as well as verification and cleanup, using no root
        // privileges and no real installer or USB operations.
        let bundle = root.join("bundle ' $(not-a-command)");
        std::fs::create_dir_all(&bundle).unwrap();
        let daemon = bundle.join("knightbusd");
        let marker = root.join("executed");
        let script = format!(
            "#!/bin/sh\n/bin/touch {}\n",
            shell_literal(&marker.to_string_lossy())
        );
        std::fs::write(&daemon, &script).unwrap();
        std::fs::write(daemon.with_file_name("knightbus-launcher"), &script).unwrap();
        let command = staged_command(
            &daemon,
            &["--install-desktop-service".into(), "501".into()],
            "=anchor apple generic and certificate leaf[subject.OU] = \"AAAAAAAAAA\"",
            "=anchor apple generic and certificate leaf[subject.OU] = \"AAAAAAAAAA\"",
        )
        .replace(
            "/private/tmp/knightbus-install.XXXXXXXX",
            &shell_literal(&root.join("stage.XXXXXXXX").to_string_lossy()),
        );
        let output = Process::new("/bin/sh")
            .args(["-c", &command])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("not signed"), "{stderr}");
        assert!(!marker.exists());
        // Only the source bundle remains; the failure trap removed staging.
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }
}
