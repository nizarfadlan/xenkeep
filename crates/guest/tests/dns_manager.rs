use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use tempfile::TempDir;

static SPAWN: Mutex<()> = Mutex::new(());

fn helper(path: &std::path::Path, request: serde_json::Value) -> std::process::Output {
    helper_with_scope(path, request, "test.invalid", "192.0.2.0/24")
}
fn helper_with_scope(
    path: &std::path::Path,
    request: serde_json::Value,
    zone: &str,
    cidr: &str,
) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_xenkeep-guest"))
        .arg("dns-manager")
        .arg("--hosts-file")
        .arg(path)
        .arg("--zone")
        .arg(zone)
        .arg("--cidr")
        .arg(cidr)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
fn record(name: &str, address: &str, vm: &str) -> serde_json::Value {
    serde_json::json!({"fqdn":name,"address":address,"vm_id":vm,"deployment":"test-deployment"})
}

#[test]
fn dns_manager_concurrent_writers_preserve_foreign_content_and_permissions() {
    let _guard = SPAWN.lock().unwrap();
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("hosts");
    let foreign = b"# foreign comment\n192.0.2.80 foreign.test.invalid other.test.invalid\n";
    std::fs::write(&path, foreign).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let first_path = path.clone();
    let first = std::thread::spawn(move || {
        helper(
            &first_path,
            serde_json::json!({"operation":"upsert","expected":null,"desired":record("a.test.invalid","192.0.2.20","vm-a")}),
        )
    });
    let second_path = path.clone();
    let second = std::thread::spawn(move || {
        helper(
            &second_path,
            serde_json::json!({"operation":"upsert","expected":null,"desired":record("b.test.invalid","192.0.2.21","vm-b")}),
        )
    });
    for result in [first.join().unwrap(), second.join().unwrap()] {
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with(std::str::from_utf8(foreign).unwrap()));
    assert!(text.contains("a.test.invalid"));
    assert!(text.contains("b.test.invalid"));
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[test]
fn dns_manager_invalid_foreign_and_stale_delete_requests_never_mutate() {
    let _guard = SPAWN.lock().unwrap();
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("hosts");
    std::fs::write(&path, "192.0.2.80 foreign.test.invalid\n").unwrap();
    for desired in [
        record("bad;touch.test.invalid", "192.0.2.20", "vm-a"),
        record("a.test.invalid", "999.2.3.4", "vm-a"),
        record("foreign.test.invalid", "192.0.2.20", "vm-a"),
        record("a.example.org", "192.0.2.20", "vm-a"),
        record("a.test.invalid", "198.51.100.20", "vm-a"),
    ] {
        let before = std::fs::read(&path).unwrap();
        assert!(
            !helper(
                &path,
                serde_json::json!({"operation":"upsert","expected":null,"desired":desired})
            )
            .status
            .success()
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    let current = record("a.test.invalid", "192.0.2.20", "vm-a");
    assert!(
        helper(
            &path,
            serde_json::json!({"operation":"upsert","expected":null,"desired":current})
        )
        .status
        .success()
    );
    let before = std::fs::read(&path).unwrap();
    for expected in [
        record("a.test.invalid", "192.0.2.21", "vm-a"),
        record("a.test.invalid", "192.0.2.20", "vm-b"),
    ] {
        assert_eq!(
            helper(
                &path,
                serde_json::json!({"operation":"delete","expected":expected})
            )
            .status
            .code(),
            Some(3)
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    assert!(
        helper(
            &path,
            serde_json::json!({"operation":"delete","expected":current})
        )
        .status
        .success()
    );
    assert!(
        helper(
            &path,
            serde_json::json!({"operation":"delete","expected":current})
        )
        .status
        .success()
    );
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        "192.0.2.80 foreign.test.invalid\n"
    );
}

#[test]
fn dns_manager_rejects_unusable_network_scope_and_host_addresses() {
    let _guard = SPAWN.lock().unwrap();
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("hosts");
    let original = b"# retained\n";
    std::fs::write(&path, original).unwrap();
    for cidr in ["0.0.0.0/0", "192.0.2.1/24"] {
        let result = helper_with_scope(
            &path,
            serde_json::json!({"operation":"upsert","expected":null,"desired":record("a.test.invalid","192.0.2.20","vm-a")}),
            "test.invalid",
            cidr,
        );
        assert!(!result.status.success(), "accepted management CIDR {cidr}");
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
    for address in ["192.0.2.0", "192.0.2.255"] {
        let result = helper(
            &path,
            serde_json::json!({"operation":"upsert","expected":null,"desired":record("a.test.invalid",address,"vm-a")}),
        );
        assert!(
            !result.status.success(),
            "accepted unusable host address {address}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
}
