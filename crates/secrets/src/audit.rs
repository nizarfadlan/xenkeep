//! A durable local audit device, deliberately independent of log shipment.
use crate::{VaultClient, client::malformed};
use reqwest::Method;
use serde_json::{Value, json};
use xenkeep_core::{Error, Result};

pub const AUDIT_DEVICE: &str = "xenkeep-file";
pub const AUDIT_FILE: &str = "/var/log/openbao/audit.json";

fn options() -> Value {
    json!({"file_path": AUDIT_FILE, "log_raw": "false", "mode": "0660", "format": "json",
        "hmac_accessor": "true"})
}

fn compatible(device: &Value) -> bool {
    device["type"] == "file"
        && device["local"] == false
        && options().as_object().is_some_and(|required| {
            required
                .iter()
                .all(|(key, expected)| device["options"][key] == *expected)
        })
        && device["options"]
            .as_object()
            .is_some_and(|values| values.keys().all(|key| options().get(key).is_some()))
}

impl VaultClient {
    /// Verify the fixed device. Incompatible configuration fails closed.
    /// OS ownership must separately be verified through the management transport.
    pub async fn audit_status(&self) -> Result<bool> {
        let value = self.api(Method::GET, &["sys", "audit"], None).await?;
        let devices = value["data"].as_object().ok_or_else(malformed)?;
        let Some(device) = devices.get("xenkeep-file/") else {
            return Ok(false);
        };
        if !compatible(device) {
            return Err(Error::Conflict(
                "managed audit device has incompatible configuration".into(),
            ));
        }
        Ok(true)
    }

    /// Enable only after a root-owned root:openbao 0660 spool has been precreated
    /// under a root-owned root:openbao 0750 directory. Never disables any device.
    pub async fn enable_file_audit(&self) -> Result<()> {
        if self.audit_status().await? {
            return Ok(());
        }
        self.api(
            Method::PUT,
            &["sys", "audit", AUDIT_DEVICE],
            Some(json!({
                "type": "file", "local": false, "options": options()
            })),
        )
        .await?;
        if !self.audit_status().await? {
            return Err(Error::Conflict(
                "audit enablement could not be verified".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_logging_and_foreign_spools_are_rejected() {
        let safe = json!({"type":"file", "local":false, "options":options()});
        assert!(compatible(&safe));
        for (key, value) in [
            ("log_raw", "true"),
            ("file_path", "/tmp/audit.json"),
            ("mode", "0666"),
            ("hmac_accessor", "false"),
            ("format", "jsonx"),
        ] {
            let mut unsafe_device = safe.clone();
            unsafe_device["options"][key] = json!(value);
            assert!(!compatible(&unsafe_device));
        }
        let mut unsafe_device = safe.clone();
        unsafe_device["options"]["prefix"] = json!("secret");
        assert!(!compatible(&unsafe_device));
        assert!(!compatible(&json!({"type":"socket", "options":options()})));
    }
}

#[cfg(test)]
mod protocol_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;
    use xenkeep_core::SecretValue;

    fn server(responses: Vec<(&'static str, Value)>) -> (VaultClient, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = thread::spawn(move || {
            for (method, response) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut buffer = [0; 4096];
                loop {
                    let count = stream.read(&mut buffer).unwrap();
                    assert_ne!(count, 0);
                    request.extend_from_slice(&buffer[..count]);
                    if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                        let headers = std::str::from_utf8(&request[..end]).unwrap();
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        if request.len() >= end + 4 + length {
                            assert!(headers.starts_with(method));
                            if method == "PUT" {
                                let body: Value =
                                    serde_json::from_slice(&request[end + 4..]).unwrap();
                                assert_eq!(body["options"], options());
                                assert_eq!(body["local"], false);
                            }
                            break;
                        }
                    }
                }
                let body = response.to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            }
        });
        let client = VaultClient {
            http: reqwest::Client::new(),
            addr: format!("http://{address}/").parse().unwrap(),
            token: SecretValue::new(b"fixture".to_vec()),
            mount: "secret".into(),
            prefix: "test".into(),
            ca_bundle: None,
        };
        (client, worker)
    }

    #[tokio::test]
    async fn repeat_enable_is_read_only_and_incompatible_device_is_not_overwritten() {
        let configured =
            json!({"data":{"xenkeep-file/":{"type":"file", "local":false, "options":options()}}});
        let (client, worker) = server(vec![
            ("GET", json!({"data":{}})),
            ("PUT", Value::Null),
            ("GET", configured.clone()),
            ("GET", configured),
        ]);
        client.enable_file_audit().await.unwrap();
        client.enable_file_audit().await.unwrap();
        worker.join().unwrap();

        let (client, worker) = server(vec![(
            "GET",
            json!({"data":{"xenkeep-file/":{"type":"socket"}}}),
        )]);
        assert!(matches!(
            client.enable_file_audit().await,
            Err(Error::Conflict(_))
        ));
        worker.join().unwrap();
    }
}
