use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use rcgen::generate_simple_self_signed;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};
use xenkeep_core::{backend::VmBackend, *};
use xenkeep_xo::Client;

// Read-contract projection, not a live-appliance compatibility fixture.
// Upstream revision: vatesfr/xen-orchestra 7c91201a13e370cfeea283b3ed73b0af0d22f4a1
// @xen-orchestra/rest-api/src/{vms/vm.controller,tasks/task.controller}.mts and
// src/open-api/oa-examples/{vm,task}.oa-example.mts. No creation fields invented.
fn xo_7c91201_read_contract() -> Value {
    let mut paths = serde_json::Map::new();
    for collection in ["pools", "vm-templates", "networks", "srs", "vms"] {
        paths.insert(
            format!("/{collection}"),
            json!({"get":{"responses":{"200":{"description":"collection of resource URLs"}}}}),
        );
        paths.insert(format!("/{collection}/{{id}}"), json!({"get":{"responses":{"200":{"description":"object", "content":{"application/json":{"schema":{"type":"object","properties":{
            "id":{"type":"string"}, "name_label":{"type":"string"}, "$pool":{"type":"string"},
            "tags":{"type":"array","items":{"type":"string"}},
            "addresses":{"type":"object","additionalProperties":{"type":"string"}},
            "VIFs":{"type":"array","items":{"type":"string"}}
        }}}}}}}}));
    }
    paths.insert(
        "/vifs/{id}".into(),
        json!({"get":{"responses":{"200":{"description":"VIF", "content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"string"},"device":{"type":"string"},"$network":{"type":"string"}}}}}}}}}),
    );
    paths.insert(
        "/vms/{id}/tags/{tag}".into(),
        json!({"put":{"responses":{"204":{"description":"tag added"}}}}),
    );
    paths.insert("/tasks/{id}".into(), json!({"get":{"responses":{"200":{"description":"task", "content":{"application/json":{"schema":{"type":"object","properties":{
        "status":{"type":"string"},"result":{}
    }}}}}}}}));
    // Merely having a DELETE route never proves the disk deletion semantics.
    paths
        .get_mut("/vms/{id}")
        .unwrap()
        .as_object_mut()
        .unwrap()
        .insert(
            "delete".into(),
            json!({"responses":{"204":{"description":"VM_destroy"}}}),
        );
    json!({"openapi":"3.0.0", "info":{"title":"XO read-contract projection","version":"7c91201"}, "paths":paths})
}

fn xo_7c91201_lifecycle_contract() -> Value {
    let mut document = xo_7c91201_read_contract();
    let vm_properties = document
        .pointer_mut(
            "/paths/~1vms~1{id}/get/responses/200/content/application~1json/schema/properties",
        )
        .and_then(Value::as_object_mut)
        .expect("VM response properties");
    vm_properties.insert("name_description".into(), json!({"type":"string"}));
    vm_properties.insert(
        "CPUs".into(),
        json!({"type":"object","properties":{"number":{"type":"integer"}}}),
    );
    vm_properties.insert(
        "memory".into(),
        json!({"type":"object","properties":{"size":{"type":"integer"}}}),
    );
    vm_properties.insert("power_state".into(), json!({"type":"string"}));
    document["paths"]["/pools/{pool}/actions/create_vm"] = json!({
        "post": {
            "requestBody": {"content":{"application/json":{"schema":{"type":"object","properties":{
                "cloud_config":{"type":"string"},"network_config":{"type":"string"},
                "cpus":{"type":"integer"},"memory":{"type":"integer"},
                "vdis":{"type":"array"},"vifs":{"type":"array"},
                "name_description":{"type":"string"}
            }}}}},
            "responses":{"202":{"description":"task accepted"}}
        }
    });
    document["paths"]["/vms/{id}/tags/{tag}"] =
        json!({"put":{"responses":{"204":{"description":"tag added"}}}});
    for action in ["start", "hard_shutdown"] {
        document["paths"][format!("/vms/{{id}}/actions/{action}")] =
            json!({"post":{"responses":{"202":{"description":"task accepted"}}}});
    }
    document["paths"]["/vms/{id}/vdis"] = json!({"get":{"responses":{"200":{"description":"disk links","content":{"application/json":{"schema":{"type":"array","items":{"type":"string"}}}}}}}});
    document["paths"]["/vdis/{id}"] = json!({"get":{"responses":{"200":{"description":"disk","content":{"application/json":{"schema":{"type":"object","properties":{"id":{"type":"string"},"size":{"type":"integer"},"$VBDs":{"type":"array","items":{"type":"string"}}}}}}}}}});
    document
}

// Projected identity routes; runtime Swagger remains the authority for support.
fn xo_identity_contract() -> Value {
    let mut document = xo_7c91201_read_contract();
    for (path, methods) in [
        ("/users", &["get"][..]),
        ("/users/{user}", &["get", "delete", "patch"][..]),
        ("/groups", &["get", "post"][..]),
        ("/groups/{group}", &["get"][..]),
        ("/groups/{group}/users/{user}", &["put", "delete"][..]),
        ("/acl-roles", &["get"][..]),
        ("/acl-roles/{role}", &["get"][..]),
        ("/acl-roles/{role}/groups/{group}", &["put"][..]),
        ("/plugins/{plugin}", &["get"][..]),
        ("/plugins/{plugin}/configuration", &["put"][..]),
        ("/plugins/{plugin}/actions/load", &["post"][..]),
    ] {
        for method in methods {
            document["paths"][path][*method] =
                json!({"responses":{"200":{"description":"identity operation"}}});
        }
    }
    document
}

struct Reply {
    status: u16,
    body: String,
    location: Option<String>,
}
impl Reply {
    fn json(value: Value) -> Self {
        Self {
            status: 200,
            body: value.to_string(),
            location: None,
        }
    }
}

struct Server {
    url: String,
    ca: PathBuf,
    requests: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.ca);
    }
}
impl Server {
    async fn new(reply: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Self {
        Self::new_with_method(move |_, path| reply(path)).await
    }

    async fn new_with_method(reply: impl Fn(&str, &str) -> Reply + Send + Sync + 'static) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let certificate = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.cert.der().clone()],
                PrivatePkcs8KeyDer::from(certificate.key_pair.serialize_der()).into(),
            )
            .unwrap();
        let ca = std::env::temp_dir().join(format!(
            "xcp-xo-protocol-{}-{}.pem",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&ca)
            .unwrap();
        std::io::Write::write_all(&mut file, certificate.cert.pem().as_bytes()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let reply = Arc::new(reply);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (socket, _) = accepted.unwrap();
                        let acceptor = acceptor.clone();
                        let requests = captured.clone();
                        let reply = reply.clone();
                        connections.spawn(async move {
                            let Ok(mut stream) = acceptor.accept(socket).await else { return; };
                            let mut request = Vec::new();
                            let mut buf = [0u8; 2048];
                            let header_end = loop {
                                if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                                    break end;
                                }
                                let Ok(n) = stream.read(&mut buf).await else { return; };
                                if n == 0 || request.len() > 16384 { return; }
                                request.extend_from_slice(&buf[..n]);
                            };
                            let headers = String::from_utf8_lossy(&request[..header_end]);
                            let content_length = headers
                                .lines()
                                .filter_map(|line| line.split_once(':'))
                                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            let expected = header_end + 4 + content_length;
                            while request.len() < expected {
                                let Ok(n) = stream.read(&mut buf).await else { return; };
                                if n == 0 || request.len().saturating_add(n) > 16384 { return; }
                                request.extend_from_slice(&buf[..n]);
                            }
                            let request = String::from_utf8(request).unwrap();
                            let request_line = request.lines().next().unwrap();
                            let mut parts = request_line.split_whitespace();
                            let method = parts.next().unwrap();
                            let path = parts.next().unwrap();
                            let response = reply(method, path);
                            requests.lock().unwrap().push(request);
                            let location = response.location.map(|s| format!("Location: {s}\r\n")).unwrap_or_default();
                            let response = format!("HTTP/1.1 {} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n{}", response.status, response.body.len(), location, response.body);
                            let _ = stream.write_all(response.as_bytes()).await;
                            let _ = stream.shutdown().await;
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Self {
            url,
            ca,
            requests,
            task,
        }
    }
    fn client(&self) -> Client {
        Client::new(
            &self.url,
            SecretValue::new(b"test-token".to_vec()),
            Duration::from_secs(2),
            Some(&self.ca),
        )
        .unwrap()
    }
    fn assert_read_only_cookie_auth(&self) {
        let requests = self.requests.lock().unwrap();
        assert!(!requests.is_empty());
        for request in requests.iter() {
            assert!(
                request.starts_with("GET "),
                "unexpected mutation: {request}"
            );
            let headers: Vec<_> = request
                .lines()
                .skip(1)
                .map(str::to_ascii_lowercase)
                .collect();
            assert_eq!(
                headers.iter().filter(|h| h.starts_with("cookie:")).count(),
                1
            );
            assert!(
                headers
                    .iter()
                    .any(|h| h == "cookie: authenticationtoken=test-token")
            );
            assert!(!headers.iter().any(|h| h.starts_with("authorization:")));
        }
    }
}

fn inventory() -> ResolvedInventory {
    ResolvedInventory {
        pool_id: "pool-a".into(),
        template_id: "template-a".into(),
        network_id: "network-a".into(),
        sr_id: "sr-a".into(),
    }
}

#[tokio::test]
async fn owned_vm_lifecycle_uses_markers_tasks_and_exclusive_disks() {
    let deleted = Arc::new(AtomicBool::new(false));
    let shared_disk = Arc::new(AtomicBool::new(false));
    let server_shared_disk = shared_disk.clone();
    let server_deleted = deleted.clone();
    let server = Server::new_with_method(move |method, path| match (method, path) {
        ("GET", "/rest/v0/docs/swagger.json") => {
            Reply::json(xo_7c91201_lifecycle_contract())
        }
        ("POST", "/rest/v0/pools/pool-a/actions/create_vm") => Reply {
            status: 202,
            body: json!({"taskId":"create-task"}).to_string(),
            location: None,
        },
        ("GET", "/rest/v0/tasks/create-task") => {
            Reply::json(json!({"status":"success","result":"vm-a"}))
        }
        ("PUT", "/rest/v0/vms/vm-a/tags/xenkeep") => Reply {
            status: 204,
            body: String::new(),
            location: None,
        },
        ("POST", "/rest/v0/vms/vm-a/actions/start") => Reply {
            status: 202,
            body: json!({"taskId":"start-task"}).to_string(),
            location: None,
        },
        ("GET", "/rest/v0/tasks/start-task") => {
            Reply::json(json!({"status":"success","result":null}))
        }
        ("DELETE", "/rest/v0/vms/vm-a") => {
            server_deleted.store(true, Ordering::SeqCst);
            Reply {
                status: 204,
                body: String::new(),
                location: None,
            }
        }
        ("GET", "/rest/v0/vms/vm-a") if server_deleted.load(Ordering::SeqCst) => Reply {
            status: 404,
            body: String::new(),
            location: None,
        },
        ("GET", "/rest/v0/vms/vm-a") => Reply::json(json!({
            "id":"vm-a","name_label":"app","$pool":"pool-a",
            "name_description":format!("xenkeep:v1:{}:request-1", "a".repeat(64)),
            "CPUs":{"number":2},"memory":{"size":1024},"power_state":"Halted",
            "tags":[],"addresses":{},"VIFs":[]
        })),
        ("GET", "/rest/v0/vms") if server_deleted.load(Ordering::SeqCst) => {
            Reply::json(json!([]))
        }
        ("GET", "/rest/v0/vms") => Reply::json(json!(["/rest/v0/vms/vm-a"])),
        ("GET", "/rest/v0/vms/vm-a/vdis") => {
            Reply::json(json!(["/rest/v0/vdis/disk-a"]))
        }
        ("GET", "/rest/v0/vdis/disk-a") => Reply::json(json!({
            "id":"disk-a","size":4096,
            "$VBDs": if server_shared_disk.load(Ordering::SeqCst) { json!(["vbd-a", "vbd-foreign"]) } else { json!(["vbd-a"]) }
        })),
        _ => panic!("unexpected request: {method} {path}"),
    })
    .await;
    let client = server.client();
    let ownership = Ownership {
        deployment: DeploymentId("a".repeat(64)),
        request_marker: "request-1".into(),
    };
    let request = CreateVmRequest {
        name: "app".into(),
        inventory: inventory(),
        resources: VmResources {
            vcpus: 2,
            memory_bytes: 1024,
            disk_bytes: 2048,
        },
        ownership: ownership.clone(),
        cloud_init: SecretValue::new(b"#cloud-config\nusers: []".to_vec()),
        network_config: Some("version: 2".into()),
    };
    let vm = client.create_stopped(&request).await.unwrap();
    assert_eq!(vm.id, VmId("vm-a".into()));
    assert_eq!(vm.ownership, ownership);
    assert_eq!(vm.resources.disk_bytes, 4096);
    assert_eq!(
        client.find_by_request(&vm.ownership).await.unwrap(),
        std::slice::from_ref(&vm)
    );
    assert_eq!(
        client.list_owned(&vm.ownership.deployment).await.unwrap(),
        std::slice::from_ref(&vm)
    );
    let mut stale = vm.clone();
    stale.ownership.request_marker = "replacement".into();
    assert!(matches!(
        client.start(&stale).await,
        Err(Error::Forbidden(_))
    ));
    client.start(&vm).await.unwrap();
    shared_disk.store(true, Ordering::SeqCst);
    assert!(matches!(
        client.destroy_owned(&vm).await,
        Err(Error::Forbidden(_))
    ));
    shared_disk.store(false, Ordering::SeqCst);
    client.destroy_owned(&vm).await.unwrap();
    client.destroy_owned(&vm).await.unwrap();
    assert!(
        client
            .list_owned(&vm.ownership.deployment)
            .await
            .unwrap()
            .is_empty()
    );

    let requests = server.requests.lock().unwrap();
    let create = requests
        .iter()
        .find(|request| request.starts_with("POST /rest/v0/pools/pool-a/actions/create_vm "))
        .expect("create request");
    let body: Value =
        serde_json::from_str(create.split_once("\r\n\r\n").unwrap().1).expect("create JSON");
    assert_eq!(
        body,
        json!({
            "name_label":"app",
            "name_description":format!("xenkeep:v1:{}:request-1", "a".repeat(64)),
            "template":"template-a","cpus":2,"memory":1024,"boot":false,
            "vifs":[{"device":"0","network":"network-a"}],
            "vdis":[{"userdevice":"0","size":2048,"sr":"sr-a"}],
            "cloud_config":"#cloud-config\nusers: []","network_config":"version: 2"
        })
    );
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("PUT /rest/v0/vms/vm-a/tags/xenkeep "))
    );
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("DELETE /rest/v0/vms/vm-a "))
    );
    for request in requests.iter() {
        let headers: Vec<_> = request
            .lines()
            .skip(1)
            .map(str::to_ascii_lowercase)
            .collect();
        assert_eq!(
            headers
                .iter()
                .filter(|header| header.starts_with("cookie:"))
                .count(),
            1
        );
        assert!(
            headers
                .iter()
                .any(|header| header == "cookie: authenticationtoken=test-token")
        );
        assert!(
            !headers
                .iter()
                .any(|header| header.starts_with("authorization:"))
        );
    }
}

#[tokio::test]
async fn authenticated_schema_is_hashed_cached_and_wss_normalized() {
    let schema = xo_7c91201_read_contract().to_string();
    let expected = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(schema.as_bytes()))
    };
    let server = Server::new(move |_| Reply {
        status: 200,
        body: schema.clone(),
        location: None,
    })
    .await;
    let client = Client::new(
        &server.url.replacen("https:", "wss:", 1),
        SecretValue::new(b"test-token".to_vec()),
        Duration::from_secs(2),
        Some(&server.ca),
    )
    .unwrap();
    assert_eq!(client.swagger_digest().await.unwrap(), expected);
    assert_eq!(
        client
            .check_capabilities(
                &inventory(),
                &[
                    VmCapability::Tags,
                    VmCapability::GuestAddresses,
                    VmCapability::TaskResults
                ]
            )
            .await
            .unwrap()
            .swagger_digest,
        expected
    );
    assert_eq!(server.requests.lock().unwrap().len(), 1);
    server.assert_read_only_cookie_auth();
}

#[tokio::test]
async fn unknown_creation_and_cleanup_semantics_never_emit_writes() {
    let server = Server::new(|_| Reply::json(xo_7c91201_read_contract())).await;
    let client = server.client();
    for capability in [
        VmCapability::CustomCloudInit,
        VmCapability::ResourceSizing,
        VmCapability::TransactionalOwnership,
        VmCapability::RequestReconciliation,
        VmCapability::OwnedDiskCleanup,
    ] {
        assert!(matches!(
            client.check_capabilities(&inventory(), &[capability]).await,
            Err(Error::UnsupportedCapability(_))
        ));
    }
    let ownership = Ownership {
        deployment: DeploymentId("deployment".into()),
        request_marker: "request-1".into(),
    };
    let resources = VmResources {
        vcpus: 2,
        memory_bytes: 1024,
        disk_bytes: 2048,
    };
    let vm = ManagedVm {
        id: VmId("vm-a".into()),
        name: "app".into(),
        ownership: ownership.clone(),
        resources: resources.clone(),
        power_state: VmPowerState::Stopped,
    };
    assert!(matches!(
        client
            .create_stopped(&CreateVmRequest {
                name: "app".into(),
                inventory: inventory(),
                resources,
                ownership: ownership.clone(),
                cloud_init: SecretValue::new(b"DO-NOT-PRINT".to_vec()),
                network_config: None,
            })
            .await,
        Err(Error::UnsupportedCapability(_))
    ));
    assert!(matches!(client.start(&vm).await, Err(Error::Forbidden(_))));
    assert!(matches!(
        client.destroy_owned(&vm).await,
        Err(Error::UnsupportedCapability(_))
    ));
    assert!(matches!(
        client.find_by_request(&ownership).await,
        Err(Error::UnsupportedCapability(_))
    ));
    server.assert_read_only_cookie_auth();
}

#[tokio::test]
async fn redirects_are_refused_and_untrusted_tls_is_rejected() {
    let destination = Server::new(|_| Reply::json(xo_7c91201_read_contract())).await;
    let target = destination.url.clone();
    let server = Server::new(move |_| Reply {
        status: 302,
        body: String::new(),
        location: Some(format!("{target}/rest/v0/docs/swagger.json")),
    })
    .await;
    assert!(matches!(
        server.client().swagger_digest().await,
        Err(Error::Forbidden(_))
    ));
    assert!(destination.requests.lock().unwrap().is_empty());
    let untrusted = Client::new(
        &destination.url,
        SecretValue::new(b"test-token".to_vec()),
        Duration::from_secs(2),
        None,
    )
    .unwrap();
    assert!(matches!(
        untrusted.swagger_digest().await,
        Err(Error::Transport(_))
    ));
    assert!(destination.requests.lock().unwrap().is_empty());
    server.assert_read_only_cookie_auth();
}

#[test]
fn insecure_origins_and_cookie_injection_are_rejected() {
    for origin in [
        "http://localhost",
        "https://user:pass@example.com",
        "https://example.com/path",
        "https://example.com?token=x",
        "https://example.com#fragment",
    ] {
        assert!(matches!(
            Client::new(
                origin,
                SecretValue::new(b"test-token".to_vec()),
                Duration::from_secs(1),
                None
            ),
            Err(Error::InvalidConfig(_))
        ));
    }
    for token in ["", "a;b=c", "a\r\nCookie: b=c", "a b", "\"quoted\""] {
        assert!(matches!(
            Client::new(
                "https://localhost",
                SecretValue::new(token.as_bytes().to_vec()),
                Duration::from_secs(1),
                None
            ),
            Err(Error::InvalidConfig(_))
        ));
    }
}

#[tokio::test]
async fn tasks_complete_fail_safely_or_timeout_without_replay() {
    for status in ["success", "failure", "future-status"] {
        let server = Server::new(move |path| {
            if path.ends_with("swagger.json") {
                Reply::json(xo_7c91201_read_contract())
            } else {
                Reply::json(
                    json!({"id":"task-a","status":status,"error":"DO-NOT-PRINT","result":"vm-a"}),
                )
            }
        })
        .await;
        let client = Client::new(
            &server.url,
            SecretValue::new(b"test-token".to_vec()),
            Duration::from_millis(250),
            Some(&server.ca),
        )
        .unwrap();
        let result = client.wait_task("task-a").await;
        match status {
            "success" => assert_eq!(result.as_ref().unwrap(), &json!("vm-a")),
            "failure" => assert!(matches!(result.as_ref(), Err(Error::Conflict(_)))),
            _ => assert!(matches!(
                result.as_ref(),
                Err(Error::UnsupportedCapability(_))
            )),
        }
        assert!(!format!("{result:?}").contains("DO-NOT-PRINT"));
        server.assert_read_only_cookie_auth();
    }
}

#[tokio::test]
async fn pending_task_transitions_to_success() {
    let polls = Arc::new(AtomicU64::new(0));
    let observed = polls.clone();
    let server = Server::new(move |path| {
        if path.ends_with("swagger.json") {
            return Reply::json(xo_7c91201_read_contract());
        }
        let status = if observed.fetch_add(1, Ordering::Relaxed) == 0 {
            "pending"
        } else {
            "success"
        };
        Reply::json(json!({"status":status,"result":null}))
    })
    .await;
    server.client().wait_task("task-a").await.unwrap();
    assert_eq!(polls.load(Ordering::Relaxed), 2);
    server.assert_read_only_cookie_auth();
}

#[tokio::test]
async fn missing_schema_fields_and_unauthorized_responses_fail_closed() {
    let server = Server::new(|_| Reply::json(json!({"openapi":"3.0.0", "paths":{}}))).await;
    for capability in [
        VmCapability::Tags,
        VmCapability::GuestAddresses,
        VmCapability::TaskResults,
    ] {
        assert!(matches!(
            server
                .client()
                .check_capabilities(&inventory(), &[capability])
                .await,
            Err(Error::UnsupportedCapability(_))
        ));
    }
    server.assert_read_only_cookie_auth();
    let denied = Server::new(|_| Reply {
        status: 403,
        body: "DO-NOT-PRINT".into(),
        location: None,
    })
    .await;
    let error = denied.client().swagger_digest().await.unwrap_err();
    assert!(matches!(error, Error::Forbidden(_)));
    assert!(!format!("{error:?}").contains("DO-NOT-PRINT"));
    denied.assert_read_only_cookie_auth();
}

#[tokio::test]
async fn inventory_is_pool_scoped_and_name_ambiguity_is_not_silently_resolved() {
    let server = Server::new(|path| {
        if path.ends_with("swagger.json") {
            return Reply::json(xo_7c91201_read_contract());
        }
        let data = match path {
            "/rest/v0/pools" => json!(["/rest/v0/pools/pool-a"]),
            "/rest/v0/pools/pool-a" => json!({"id":"pool-a","name_label":"lab"}),
            "/rest/v0/vm-templates" => json!([
                "/rest/v0/vm-templates/template-a",
                "/rest/v0/vm-templates/template-b"
            ]),
            "/rest/v0/vm-templates/template-a" => {
                json!({"id":"template-a","name_label":"debian","$pool":"pool-a"})
            }
            "/rest/v0/vm-templates/template-b" => {
                json!({"id":"template-b","name_label":"debian","$pool":"pool-b"})
            }
            "/rest/v0/networks" => json!(["/rest/v0/networks/network-a"]),
            "/rest/v0/networks/network-a" => {
                json!({"id":"network-a","name_label":"management","$pool":"pool-a"})
            }
            "/rest/v0/srs" => json!(["/rest/v0/srs/sr-a", "/rest/v0/srs/sr-b"]),
            "/rest/v0/srs/sr-a" => json!({"id":"sr-a","name_label":"storage","$pool":"pool-a"}),
            "/rest/v0/srs/sr-b" => json!({"id":"sr-b","name_label":"storage","$pool":"pool-a"}),
            _ => panic!("unexpected request: {path}"),
        };
        Reply::json(data)
    })
    .await;
    let client = server.client();
    let mut selection = InventorySelection {
        pool: "lab".into(),
        template: "debian".into(),
        network: "management".into(),
        sr: "storage".into(),
    };
    assert!(matches!(
        client.resolve_inventory(&selection).await,
        Err(Error::Conflict(_))
    ));
    selection.sr = "sr-a".into();
    assert_eq!(
        client.resolve_inventory(&selection).await.unwrap(),
        inventory()
    );
    selection.template = "template-b".into();
    assert!(matches!(
        client.resolve_inventory(&selection).await,
        Err(Error::Conflict(_))
    ));
    server.assert_read_only_cookie_auth();
}

#[tokio::test]
async fn guest_addresses_preserve_unknown_network_and_foreign_name_collisions() {
    let server = Server::new(|path| Reply::json(match path {
        "/rest/v0/docs/swagger.json" => xo_7c91201_read_contract(),
        "/rest/v0/vms" => json!(["/rest/v0/vms/vm-a","/rest/v0/vms/vm-b"]),
        "/rest/v0/vms/vm-a" => json!({"id":"vm-a","name_label":"app","$pool":"pool-a","addresses":{"0/ipv4/0":"192.0.2.10","1/ipv4/0":"192.0.2.11"},"VIFs":["vif-0","vif-1"]}),
        "/rest/v0/vms/vm-b" => json!({"id":"vm-b","name_label":"app","$pool":"pool-a","VIFs":[]}),
        "/rest/v0/vifs/vif-0" => json!({"id":"vif-0","device":"0","$network":"network-a"}),
        "/rest/v0/vifs/vif-1" => json!({"id":"vif-1","device":"1","$network":"network-b"}),
        _ => panic!("unexpected request: {path}"),
    })).await;
    let client = server.client();
    let entries = client.find_by_name("pool-a", "app").await.unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|v| v.managed.is_none()));
    let addresses = client.guest_addresses(&VmId("vm-a".into())).await.unwrap();
    assert_eq!(
        addresses
            .iter()
            .map(|v| v.address.to_string())
            .collect::<Vec<_>>(),
        ["192.0.2.10", "192.0.2.11"]
    );
    assert_eq!(
        addresses
            .iter()
            .map(|address| address.network_id.as_deref())
            .collect::<Vec<_>>(),
        [Some("network-a"), Some("network-b")]
    );
    server.assert_read_only_cookie_auth();
}

#[tokio::test]
async fn malicious_collection_links_cannot_forward_credentials() {
    let server = Server::new(|path| {
        if path.ends_with("swagger.json") {
            Reply::json(xo_7c91201_read_contract())
        } else {
            Reply::json(json!(["https://foreign.example/rest/v0/vms/vm-a"]))
        }
    })
    .await;
    assert!(matches!(
        server.client().find_by_name("pool-a", "app").await,
        Err(Error::Forbidden(_))
    ));
    assert_eq!(server.requests.lock().unwrap().len(), 2);
    server.assert_read_only_cookie_auth();
}

#[tokio::test]
async fn missing_pool_schema_or_observation_is_unsupported_not_absence() {
    for schema_has_pool in [false, true] {
        let server = Server::new(move |path| {
            if path.ends_with("swagger.json") {
                let mut schema = xo_7c91201_read_contract();
                if !schema_has_pool {
                    schema["paths"]["/vms/{id}"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"].as_object_mut().unwrap().remove("$pool");
                }
                return Reply::json(schema);
            }
            Reply::json(match path {
                "/rest/v0/vms" => json!(["/rest/v0/vms/vm-a"]),
                "/rest/v0/vms/vm-a" => json!({"id":"vm-a", "name_label":"app"}),
                _ => panic!("unexpected request: {path}"),
            })
        }).await;
        assert!(matches!(
            server.client().find_by_name("pool-a", "app").await,
            Err(Error::UnsupportedCapability(_))
        ));
        if !schema_has_pool {
            assert_eq!(server.requests.lock().unwrap().len(), 1);
        }
        server.assert_read_only_cookie_auth();
    }
}

#[tokio::test]
async fn inventory_requires_pool_schema_and_observed_association() {
    for schema_has_pool in [false, true] {
        let server = Server::new(move |path| {
            if path.ends_with("swagger.json") {
                let mut schema = xo_7c91201_read_contract();
                if !schema_has_pool {
                    schema["paths"]["/vm-templates/{id}"]["get"]["responses"]["200"]["content"]
                            ["application/json"]["schema"]["properties"]
                            .as_object_mut()
                            .unwrap()
                            .remove("$pool");
                }
                return Reply::json(schema);
            }
            Reply::json(match path {
                "/rest/v0/pools" => json!(["/rest/v0/pools/pool-a"]),
                "/rest/v0/pools/pool-a" => json!({"id":"pool-a", "name_label":"lab"}),
                "/rest/v0/vm-templates" => json!(["/rest/v0/vm-templates/template-a"]),
                "/rest/v0/vm-templates/template-a" => {
                    json!({"id":"template-a", "name_label":"debian"})
                }
                "/rest/v0/networks" | "/rest/v0/srs" => json!([]),
                _ => panic!("unexpected request: {path}"),
            })
        })
        .await;
        let selection = InventorySelection {
            pool: "lab".into(),
            template: "debian".into(),
            network: "management".into(),
            sr: "storage".into(),
        };
        assert!(matches!(
            server.client().resolve_inventory(&selection).await,
            Err(Error::UnsupportedCapability(_))
        ));
        server.assert_read_only_cookie_auth();
    }
}

#[tokio::test]
async fn access_reconciliation_revokes_changed_users_and_applies_exact_group_memberships() {
    let viewer_created = Arc::new(AtomicBool::new(false));
    let created = viewer_created.clone();
    let server = Server::new_with_method(move |method, path| match (method, path) {
        ("GET", "/rest/v0/docs/swagger.json") => Reply::json(xo_identity_contract()),
        ("GET", "/rest/v0/groups") => {
            let mut groups = vec![json!({"id":"operators","name":"infra-operators"})];
            if created.load(Ordering::SeqCst) {
                groups.push(json!({"id":"viewers","name":"infra-viewers"}));
            }
            Reply::json(json!(groups))
        }
        ("POST", "/rest/v0/groups") => {
            created.store(true, Ordering::SeqCst);
            Reply::json(json!(null))
        }
        ("GET", "/rest/v0/acl-roles") => Reply::json(json!([
            "/rest/v0/acl-roles/operator-role",
            "/rest/v0/acl-roles/viewer-role"
        ])),
        ("GET", "/rest/v0/acl-roles/operator-role") => {
            Reply::json(json!({"id":"operator-role","name":"infra-operator"}))
        }
        ("GET", "/rest/v0/acl-roles/viewer-role") => {
            Reply::json(json!({"id":"viewer-role","name":"infra-viewer"}))
        }
        ("GET", "/rest/v0/users") => Reply::json(json!([
            "/rest/v0/users/removed",
            "/rest/v0/users/admin",
            "/rest/v0/users/operator",
            "/rest/v0/users/viewer",
            "/rest/v0/users/case-mismatch"
        ])),
        ("GET", "/rest/v0/users/removed") => {
            Reply::json(json!({"id":"removed","name":"former-user"}))
        }
        ("GET", "/rest/v0/users/admin") => {
            Reply::json(json!({"id":"admin","name":"administrator"}))
        }
        ("GET", "/rest/v0/users/operator") => {
            Reply::json(json!({"id":"operator","name":"operator"}))
        }
        ("GET", "/rest/v0/users/viewer") => Reply::json(json!({"id":"viewer","name":"viewer"})),
        ("GET", "/rest/v0/users/case-mismatch") => {
            Reply::json(json!({"id":"case-mismatch","name":"Unknown"}))
        }
        ("GET", _) => panic!("unexpected read {path}"),
        _ => Reply::json(json!(null)),
    })
    .await;
    let memberships = [
        ("removed-subject", "former-user", vec![]),
        ("admin-subject", "administrator", vec!["infra-admins"]),
        (
            "operator-subject",
            "operator",
            vec!["infra-operators", "infra-viewers"],
        ),
        (
            "viewer-subject",
            "viewer",
            vec!["infra-viewers", "unmanaged-group"],
        ),
        ("missing-subject", "unknown", vec!["infra-admins"]),
    ]
    .map(|(subject_id, username, groups)| Membership {
        subject_id: subject_id.into(),
        username: username.into(),
        groups: groups.into_iter().map(str::to_owned).collect(),
    });
    server
        .client()
        .reconcile_human_access(&memberships, &["removed-subject".into()])
        .await
        .unwrap();
    let requests = server.requests.lock().unwrap();
    let writes: Vec<_> = requests
        .iter()
        .filter(|request| !request.starts_with("GET "))
        .map(|request| {
            let body = request.split_once("\r\n\r\n").unwrap().1;
            (
                request.lines().next().unwrap().to_owned(),
                if body.is_empty() {
                    None
                } else {
                    Some(serde_json::from_str::<Value>(body).unwrap())
                },
            )
        })
        .collect();
    assert_eq!(
        writes,
        vec![
            (
                "POST /rest/v0/groups HTTP/1.1".into(),
                Some(json!({"name":"infra-viewers"}))
            ),
            (
                "PUT /rest/v0/acl-roles/operator-role/groups/operators HTTP/1.1".into(),
                None
            ),
            (
                "PUT /rest/v0/acl-roles/viewer-role/groups/viewers HTTP/1.1".into(),
                None
            ),
            ("DELETE /rest/v0/users/removed HTTP/1.1".into(), None),
            (
                "PATCH /rest/v0/users/admin HTTP/1.1".into(),
                Some(json!({"permission":"admin"}))
            ),
            (
                "DELETE /rest/v0/groups/operators/users/admin HTTP/1.1".into(),
                None
            ),
            (
                "DELETE /rest/v0/groups/viewers/users/admin HTTP/1.1".into(),
                None
            ),
            (
                "PATCH /rest/v0/users/operator HTTP/1.1".into(),
                Some(json!({"permission":"none"}))
            ),
            (
                "PUT /rest/v0/groups/operators/users/operator HTTP/1.1".into(),
                None
            ),
            (
                "PUT /rest/v0/groups/viewers/users/operator HTTP/1.1".into(),
                None
            ),
            (
                "PATCH /rest/v0/users/viewer HTTP/1.1".into(),
                Some(json!({"permission":"none"}))
            ),
            (
                "DELETE /rest/v0/groups/operators/users/viewer HTTP/1.1".into(),
                None
            ),
            (
                "PUT /rest/v0/groups/viewers/users/viewer HTTP/1.1".into(),
                None
            ),
        ]
    );
}

#[tokio::test]
async fn missing_identity_operations_fail_before_any_mutation() {
    for (path, method, oidc) in [
        ("/users", "get", false),
        ("/users/{user}", "get", false),
        ("/users/{user}", "delete", false),
        ("/users/{user}", "patch", false),
        ("/groups", "get", false),
        ("/groups", "post", false),
        ("/groups/{group}/users/{user}", "put", false),
        ("/groups/{group}/users/{user}", "delete", false),
        ("/acl-roles", "get", false),
        ("/acl-roles/{role}/groups/{group}", "put", false),
        ("/plugins/{plugin}", "get", true),
        ("/plugins/{plugin}/configuration", "put", true),
        ("/plugins/{plugin}/actions/load", "post", true),
    ] {
        let mut schema = xo_identity_contract();
        schema["paths"][path]
            .as_object_mut()
            .unwrap()
            .remove(method);
        let server = Server::new(move |_| Reply::json(schema.clone())).await;
        let client = server.client();
        let error = if oidc {
            client
                .configure_oidc(
                    "https://idp.test/realms/infra",
                    &SecretValue::new(b"secret".to_vec()),
                )
                .await
        } else {
            client.reconcile_human_access(&[], &[]).await
        }
        .unwrap_err();
        let Error::UnsupportedCapability(message) = error else {
            panic!("{error:?}")
        };
        assert!(message.contains(&method.to_ascii_uppercase()));
        assert!(message.contains(path.split('/').nth(1).unwrap()));
        assert!(message.contains("Swagger SHA-256"));
        assert_eq!(server.requests.lock().unwrap().len(), 1);
        server.assert_read_only_cookie_auth();
    }
}

#[tokio::test]
async fn absent_exact_acl_roles_never_assign_permissions_or_delete_users() {
    let server = Server::new(|path| {
        Reply::json(match path {
            "/rest/v0/docs/swagger.json" => xo_identity_contract(),
            "/rest/v0/groups" => json!([
                {"id":"operators","name":"infra-operators"},
                {"id":"viewers","name":"infra-viewers"}
            ]),
            "/rest/v0/acl-roles" => json!([
                {"id":"wrong-name","name":"infra-operators"},
                {"id":"viewer-role","name":"infra-viewer"}
            ]),
            _ => panic!("unexpected request {path}"),
        })
    })
    .await;
    let error = server
        .client()
        .reconcile_human_access(&[], &[])
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::Conflict(message) if message == "create XO ACL roles infra-operator and infra-viewer with the privileges your XO version supports, then rerun")
    );
    server.assert_read_only_cookie_auth();
}

#[tokio::test]
async fn oidc_configuration_uses_only_supported_fields_then_loads_the_plugin() {
    for (properties, expected) in [
        (
            json!({"clientId":{},"clientSecret":{},"issuer":{},"discoveryURL":{},"scope":{},"usernameField":{},"groupsField":{},"unknown":{}}),
            json!({"clientId":"xen-orchestra","clientSecret":"oidc-secret","issuer":"https://idp.test/realms/infra","discoveryURL":"https://idp.test/realms/infra/.well-known/openid-configuration","scope":"openid profile email groups","usernameField":"preferred_username","groupsField":"groups"}),
        ),
        (
            json!({"clientId":{},"clientSecret":{},"issuer":{}}),
            json!({"clientId":"xen-orchestra","clientSecret":"oidc-secret","issuer":"https://idp.test/realms/infra"}),
        ),
        (
            json!({"clientId":{},"clientSecret":{},"discoveryURL":{}}),
            json!({"clientId":"xen-orchestra","clientSecret":"oidc-secret","discoveryURL":"https://idp.test/realms/infra/.well-known/openid-configuration"}),
        ),
    ] {
        let server = Server::new_with_method(move |method, path| match (method, path) {
            ("GET", "/rest/v0/docs/swagger.json") => Reply::json(xo_identity_contract()),
            ("GET", "/rest/v0/plugins/auth-oidc") => {
                Reply::json(json!({"configurationSchema":{"properties":properties}}))
            }
            ("PUT", "/rest/v0/plugins/auth-oidc/configuration")
            | ("POST", "/rest/v0/plugins/auth-oidc/actions/load") => Reply::json(json!(null)),
            _ => panic!("unexpected request {method} {path}"),
        })
        .await;
        server
            .client()
            .configure_oidc(
                "https://idp.test/realms/infra",
                &SecretValue::new(b"oidc-secret".to_vec()),
            )
            .await
            .unwrap();
        let requests = server.requests.lock().unwrap();
        assert_eq!(requests.len(), 4);
        assert!(requests[2].starts_with("PUT /rest/v0/plugins/auth-oidc/configuration "));
        let body: Value =
            serde_json::from_str(requests[2].split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body, expected);
        assert!(requests[3].starts_with("POST /rest/v0/plugins/auth-oidc/actions/load "));
    }
}

#[tokio::test]
async fn unsupported_plugin_schemas_never_emit_configuration_or_load_writes() {
    for plugin in [
        json!({}),
        json!({"configurationSchema":{"properties":[]}}),
        json!({"configurationSchema":{"properties":{"clientSecret":{},"issuer":{}}}}),
        json!({"configurationSchema":{"properties":{"clientId":{},"issuer":{}}}}),
        json!({"configurationSchema":{"properties":{"clientId":{},"clientSecret":{}}}}),
    ] {
        let server = Server::new(move |path| {
            Reply::json(match path {
                "/rest/v0/docs/swagger.json" => xo_identity_contract(),
                "/rest/v0/plugins/auth-oidc" => plugin.clone(),
                _ => panic!("unexpected request {path}"),
            })
        })
        .await;
        let error = server
            .client()
            .configure_oidc(
                "https://idp.test/realms/infra",
                &SecretValue::new(b"secret".to_vec()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::UnsupportedCapability(message) if message == "XO auth-oidc configuration schema")
        );
        server.assert_read_only_cookie_auth();
    }
}

#[tokio::test]
async fn rejected_oidc_configuration_never_loads_the_plugin_or_exposes_response_bodies() {
    let server = Server::new_with_method(|method, path| match (method, path) {
        ("GET", "/rest/v0/docs/swagger.json") => Reply::json(xo_identity_contract()),
        ("GET", "/rest/v0/plugins/auth-oidc") => Reply::json(json!({"configurationSchema":{"properties":{"clientId":{},"clientSecret":{},"issuer":{}}}})),
        ("PUT", "/rest/v0/plugins/auth-oidc/configuration") => Reply {
            status: 403, body: "DO-NOT-PRINT".into(), location: None,
        },
        _ => panic!("unexpected request {method} {path}"),
    }).await;
    let error = server
        .client()
        .configure_oidc(
            "https://idp.test/realms/infra",
            &SecretValue::new(b"secret".to_vec()),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Forbidden(_)));
    assert!(!format!("{error:?}").contains("DO-NOT-PRINT"));
    assert_eq!(server.requests.lock().unwrap().len(), 3);
}
