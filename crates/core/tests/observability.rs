use std::path::Path;
use std::process::Command;

fn assets() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets"))
}

#[test]
fn prometheus_scrapes_only_installed_loopback_sources() {
    let value: serde_yaml::Value =
        serde_yaml::from_slice(&std::fs::read(assets().join("prometheus.yml")).unwrap()).unwrap();
    let jobs = value["scrape_configs"].as_sequence().unwrap();
    let expected = [
        ("prometheus", "127.0.0.1:9090"),
        ("node", "127.0.0.1:9100"),
        ("alloy", "127.0.0.1:12345"),
        ("loki", "127.0.0.1:3100"),
    ];
    assert_eq!(jobs.len(), expected.len());
    for (name, endpoint) in expected {
        let job = jobs
            .iter()
            .find(|job| job["job_name"].as_str() == Some(name))
            .unwrap();
        assert_eq!(
            job["static_configs"][0]["targets"][0].as_str(),
            Some(endpoint)
        );
    }
}

#[test]
fn audit_shipper_units_remain_independent_and_restricted() {
    let openbao = std::fs::read_to_string(assets().join("openbao.service")).unwrap();
    let shipper = std::fs::read_to_string(assets().join("audit-shipper.service")).unwrap();
    for dependency in ["Requires", "BindsTo", "PartOf"] {
        let key = format!("{dependency}=");
        assert!(
            !openbao
                .lines()
                .any(|line| line.starts_with(&key) && line.contains("audit-shipper"))
        );
        assert!(
            !shipper
                .lines()
                .any(|line| line.starts_with(&key) && line.contains("openbao.service"))
        );
    }
    assert!(
        !openbao
            .lines()
            .any(|line| line.starts_with("LogsDirectory="))
    );
    assert!(shipper.contains("ReadOnlyPaths=/var/log/openbao"));
    assert!(shipper.contains("ReadWritePaths=/var/lib/audit-shipper"));
    assert!(shipper.lines().any(|line| line == "CapabilityBoundingSet="));
}

#[test]
#[ignore = "requires the pinned Alloy binary from the isolated guest asset harness"]
fn pinned_alloy_accepts_the_shipping_configuration() {
    let binary = std::env::var_os("XENKEEP_ALLOY_BIN")
        .expect("explicit path to the digest-verified pinned Alloy binary is required");
    let output = Command::new(binary)
        .arg("validate")
        .arg(assets().join("alloy.conf"))
        .env(
            "XENKEEP_LOKI_URL",
            "https://loki.example.test/loki/api/v1/push",
        )
        .output()
        .expect("pinned Alloy validator must start");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
