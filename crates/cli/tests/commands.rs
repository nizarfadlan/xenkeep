use std::{
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct ConfigFile(PathBuf);
impl ConfigFile {
    fn new(contents: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "xenkeep-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("config.yaml");
        std::fs::write(&path, contents).unwrap();
        Self(path)
    }
}
impl Drop for ConfigFile {
    fn drop(&mut self) {
        if let Some(directory) = self.0.parent() {
            let _ = std::fs::remove_dir_all(directory);
        }
    }
}

fn invoke(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xenkeep"))
        .args(arguments)
        .env_remove("XOA_TOKEN")
        .output()
        .unwrap()
}

#[test]
fn help_exposes_commands_and_global_options() {
    let output = invoke(&["--help"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for command in [
        "version",
        "vm",
        "destroy",
        "status",
        "ssh",
        "reconcile-access",
        "backup",
        "restore",
        "provision",
        "--config",
        "--dry-run",
    ] {
        assert!(text.contains(command), "missing {command}: {text}");
    }
    let provision_help = invoke(&["provision", "--help"]);
    assert!(provision_help.status.success());
    let text = String::from_utf8(provision_help.stdout).unwrap();
    for stage in ["infra", "idp", "oidc"] {
        assert!(text.contains(stage), "missing {stage}: {text}");
    }
}

#[test]
fn version_flag_never_requires_configuration_or_credentials() {
    let output = invoke(&["--version"]);
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains(env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn component_version_command_reports_embedded_lock_without_network() {
    let directory = ConfigFile::new("");
    let output = Command::new(env!("CARGO_BIN_EXE_xenkeep"))
        .current_dir(directory.0.parent().unwrap())
        .args(["version"])
        .output()
        .unwrap();
    // An existing invalid default config must not be silently ignored.
    assert!(!output.status.success());
    std::fs::remove_file(&directory.0).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_xenkeep"))
        .current_dir(directory.0.parent().unwrap())
        .arg("version")
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for component in ["openbao:", "keycloak:", "coredns:", "artifact lock:"] {
        assert!(text.contains(component), "{text}");
    }
}

#[test]
fn destroy_alias_reaches_identical_operation_validation() {
    let file = ConfigFile::new("xo: [invalid");
    let config = file.0.to_str().unwrap();
    let canonical = invoke(&["vm", "destroy", "app01", "-c", config]);
    let alias = invoke(&["destroy", "vm", "app01", "-c", config]);
    assert_eq!(canonical.status.code(), Some(1));
    assert_eq!(alias.status.code(), canonical.status.code());
    assert_eq!(alias.stderr, canonical.stderr);
    assert!(canonical.stdout.is_empty());
}

#[test]
fn every_runtime_route_accepts_global_options_after_subcommands() {
    let file = ConfigFile::new("xo: [invalid");
    for route in [
        vec!["vm", "create", "app01"],
        vec!["vm", "list"],
        vec!["vm", "destroy", "app01"],
        vec!["ssh", "app01"],
        vec!["status"],
        vec!["reconcile-access"],
        vec!["backup"],
        vec!["backup", "--confirm-quiescent"],
        vec![
            "restore",
            "backup.age",
            "--target-deployment",
            "disposable",
            "--confirm-empty-target",
            "--stdin",
        ],
    ] {
        let mut args = route;
        args.extend(["--dry-run", "-v", "--config", file.0.to_str().unwrap()]);
        let output = invoke(&args);
        assert_eq!(output.status.code(), Some(1));
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("invalid YAML configuration")
        );
    }
}

#[test]
fn invalid_config_and_verbose_output_do_not_echo_credentials() {
    let secret = "DO_NOT_PRINT_THIS_PASSWORD";
    let file = ConfigFile::new(&format!("password: {secret}\n"));
    let output = Command::new(env!("CARGO_BIN_EXE_xenkeep"))
        .args([
            "-v",
            "--dry-run",
            "-c",
            file.0.to_str().unwrap(),
            "vm",
            "create",
            "app01",
        ])
        .env("XOA_TOKEN", secret)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
}

#[test]
fn missing_name_and_unknown_route_are_usage_errors() {
    for args in [
        &["vm", "create"][..],
        &["destroy", "vm"][..],
        &["not-a-command"][..],
    ] {
        let output = invoke(args);
        assert_eq!(output.status.code(), Some(2));
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn explicit_missing_version_config_fails_instead_of_hiding_configuration_error() {
    let file = ConfigFile::new("");
    let missing = file.0.with_file_name("missing.yaml");
    let output = invoke(&["version", "-c", missing.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("cannot read configuration file")
    );
}
