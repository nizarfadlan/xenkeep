use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn evaluate(expected_issuer: &str, final_url: &str, body: &[u8]) -> bool {
    if final_url != format!("{expected_issuer}/.well-known/openid-configuration") {
        return false;
    }
    matches!(
        serde_json::from_slice::<serde_json::Value>(body),
        Ok(serde_json::Value::Object(object))
            if object.get("issuer").and_then(serde_json::Value::as_str) == Some(expected_issuer)
    )
}

fn probe() -> Option<bool> {
    let configuration = fs::read_to_string("/etc/xenkeep/identity-probe.conf").ok()?;
    let mut lines = configuration.lines();
    let issuer = lines.next()?;
    if issuer.is_empty() || lines.next().is_some() {
        return None;
    }
    let ca = fs::read("/etc/xenkeep/tls/ca.crt").ok()?;
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).ok()?)
        .build()
        .ok()?;
    let response = client
        .get(format!("{issuer}/.well-known/openid-configuration"))
        .send()
        .ok()?
        .error_for_status()
        .ok()?;
    let final_url = response.url().to_string();
    let mut body = Vec::new();
    response.take(65_537).read_to_end(&mut body).ok()?;
    Some(evaluate(issuer, &final_url, &body))
}

fn write_metrics(output: &Path, success: bool) -> io::Result<()> {
    let checked = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let parent = output
        .parent()
        .ok_or_else(|| io::Error::other("invalid metrics path"))?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".identity-")
        .tempfile_in(parent)?;
    writeln!(
        temporary,
        "xenkeep_identity_discovery_success {}",
        u8::from(success)
    )?;
    writeln!(
        temporary,
        "xenkeep_identity_discovery_checked_seconds {checked}"
    )?;
    temporary.flush()?;
    temporary.as_file().sync_all()?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    temporary.persist(output).map_err(|error| error.error)?;
    Ok(())
}

/// Refresh the identity discovery textfile, recording probe failures without response data.
pub fn run() -> u8 {
    let success = probe().unwrap_or(false);
    if write_metrics(
        Path::new("/var/lib/node-exporter/textfile/identity.prom"),
        success,
    )
    .is_err()
    {
        eprintln!("cannot write identity discovery metrics");
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_probe_records_real_failure_without_leaking_response_data() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let output = directory.path().join("identity.prom");
        let issuer = "https://identity.example.test/realms/infra";
        let url = format!("{issuer}/.well-known/openid-configuration");
        for (body, expected) in [
            (serde_json::json!({"issuer": issuer, "password": "must-not-be-exported"}).to_string(), true),
            (serde_json::json!({"issuer": "https://wrong.example.test", "password": "must-not-be-exported"}).to_string(), false),
            ("private response content".to_owned(), false),
            ("[]".to_owned(), false),
        ] {
            let success = evaluate(issuer, &url, body.as_bytes());
            assert_eq!(success, expected);
            write_metrics(&output, success).expect("write metrics");
            let metrics = fs::read_to_string(&output).expect("read metrics");
            let mut lines = metrics.lines();
            assert_eq!(
                lines.next(),
                Some(format!("xenkeep_identity_discovery_success {}", u8::from(expected)).as_str())
            );
            let checked = lines.next().expect("timestamp metric");
            let timestamp = checked.strip_prefix("xenkeep_identity_discovery_checked_seconds ").expect("timestamp name");
            assert!(timestamp.parse::<u64>().expect("timestamp value") > 0);
            assert_eq!(lines.next(), None);
            assert!(!metrics.contains("must-not-be-exported"));
            assert!(!metrics.contains("private response content"));
            assert_eq!(fs::metadata(&output).expect("metrics metadata").permissions().mode() & 0o777, 0o644);
        }
        let body = serde_json::json!({"issuer": issuer}).to_string();
        assert!(!evaluate(
            issuer,
            "https://wrong.example.test",
            body.as_bytes()
        ));
        assert!(!evaluate(issuer, &format!("{url}/"), body.as_bytes()));
    }
}
