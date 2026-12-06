use rcgen::generate_simple_self_signed;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::{JoinHandle, JoinSet},
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer},
};
use url::Url;
use xenkeep_core::{
    backend::{DashboardBackend, IdentityBackend},
    *,
};
use xenkeep_kc::{AdminAuth, Client, discovery_ready, grafana};

// Protocol projection of https://www.keycloak.org/docs-api/26.8.2/rest-api/index.html.
// These mocks prove consumer semantics, not acceptance against a live Keycloak installation.
#[derive(Clone)]
struct Request {
    method: String,
    target: String,
    body: Value,
    authorization: Option<String>,
}
#[derive(Default)]
struct State {
    documents: BTreeMap<String, Value>,
    memberships: BTreeMap<String, BTreeSet<String>>,
    role_mappings: BTreeMap<String, Vec<Value>>,
    requests: Vec<Request>,
    replies: BTreeMap<(String, String), (u16, Value)>,
    conflict: Option<(String, bool)>,
    deny_admin: bool,
    deny_auth: bool,
    redirect_admin: bool,
    omit_role: bool,
}
impl State {
    fn respond(&mut self, request: Request) -> (u16, Value) {
        let url = Url::parse(&format!("https://localhost{}", request.target)).unwrap();
        let path = url.path();
        let query: BTreeMap<_, _> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        self.requests.push(request.clone());
        if let Some(reply) = self
            .replies
            .get(&(request.method.clone(), request.target.clone()))
        {
            return reply.clone();
        }
        if path.ends_with("/protocol/openid-connect/token") {
            return if self.deny_auth {
                (401, json!({"error":"credential-test-sentinel"}))
            } else {
                (
                    200,
                    json!({"token_type":"Bearer","access_token":"test-access-token"}),
                )
            };
        }
        if self.deny_admin {
            return (403, json!({"error":"credential-test-sentinel"}));
        }
        if self.redirect_admin {
            return (302, Value::Null);
        }
        if request.authorization.as_deref() != Some("Bearer test-access-token") {
            return (401, Value::Null);
        }
        if path.contains("/roles/") && path.contains("/clients/realm-management-uuid/") {
            if self.omit_role {
                return (404, Value::Null);
            }
            let role = path.rsplit('/').next().unwrap();
            return (
                200,
                json!({"id":format!("role-{role}"),"name":role,"clientRole":true,"containerId":"realm-management-uuid"}),
            );
        }
        if path.ends_with("/service-account-user") {
            let client = path.trim_end_matches("/service-account-user");
            let uuid = client.rsplit('/').next().unwrap();
            return (
                200,
                json!({"id":format!("service-{uuid}"),"username":format!("service-account-{uuid}"),"enabled":true,"serviceAccountClientId":uuid}),
            );
        }
        if path.ends_with("/role-mappings") {
            return (200, json!({"clientMappings":{},"realmMappings":[]}));
        }
        if path.contains("/role-mappings/") {
            let roles = self.role_mappings.entry(path.into()).or_default();
            match request.method.as_str() {
                "GET" => return (200, json!(roles)),
                "POST" => {
                    roles.extend(request.body.as_array().unwrap().iter().cloned());
                    return (204, Value::Null);
                }
                "DELETE" => {
                    roles.retain(|role| {
                        !request
                            .body
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|r| r["id"] == role["id"])
                    });
                    return (204, Value::Null);
                }
                _ => return (405, Value::Null),
            }
        }
        if path.contains("/users/") && path.contains("/groups") {
            let (user, group) = path.split_once("/groups").unwrap();
            let current = self.memberships.entry(user.into()).or_default();
            match request.method.as_str() {
                "GET" => {
                    let values: Vec<_> = current
                        .iter()
                        .map(|id| {
                            self.documents[&format!("/admin/realms/infra/groups/{id}")].clone()
                        })
                        .collect();
                    let first = query.get("first").map(|n| n.parse().unwrap()).unwrap_or(0);
                    let max = query.get("max").map(|n| n.parse().unwrap()).unwrap_or(100);
                    return (
                        200,
                        json!(values.into_iter().skip(first).take(max).collect::<Vec<_>>()),
                    );
                }
                "PUT" => {
                    current.insert(group.trim_start_matches('/').into());
                    return (204, Value::Null);
                }
                "DELETE" => {
                    current.remove(group.trim_start_matches('/'));
                    return (204, Value::Null);
                }
                _ => return (405, Value::Null),
            }
        }
        if path.contains("/default-client-scopes") {
            let (client, scope) = path.split_once("/default-client-scopes").unwrap();
            let key = format!("scopes:{client}");
            let current = self.memberships.entry(key).or_default();
            if request.method == "PUT" {
                current.insert(scope.trim_start_matches('/').into());
                return (204, Value::Null);
            }
            return (
                200,
                json!(
                    current
                        .iter()
                        .map(|id| json!({"id":id,"name":"groups"}))
                        .collect::<Vec<_>>()
                ),
            );
        }
        if path.ends_with("/client-secret") && request.method == "GET" {
            let uuid = path
                .trim_end_matches("/client-secret")
                .rsplit('/')
                .next()
                .unwrap();
            return (
                200,
                json!({"type":"secret","value":format!("stable-secret-{uuid}")}),
            );
        }
        match request.method.as_str() {
            "GET" => {
                if let Some(value) = self.documents.get(path) {
                    return (200, value.clone());
                }
                if path == "/admin/realms/infra" {
                    return (404, Value::Null);
                }
                let prefix = format!("{path}/");
                let mut values: Vec<Value> = self
                    .documents
                    .iter()
                    .filter(|(key, _)| {
                        key.starts_with(&prefix) && !key[prefix.len()..].contains('/')
                    })
                    .map(|(_, v)| v.clone())
                    .collect();
                for (parameter, field) in [
                    ("clientId", "clientId"),
                    ("username", "username"),
                    ("search", "name"),
                ] {
                    if let Some(expected) = query.get(parameter) {
                        values.retain(|v| v[field].as_str() == Some(expected));
                    }
                }
                let first = query.get("first").map(|n| n.parse().unwrap()).unwrap_or(0);
                let max = query
                    .get("max")
                    .map(|n| n.parse().unwrap())
                    .unwrap_or(usize::MAX);
                (
                    200,
                    json!(values.into_iter().skip(first).take(max).collect::<Vec<_>>()),
                )
            }
            "POST" => {
                let mut value = request.body;
                if path == "/admin/realms" {
                    self.documents.insert("/admin/realms/infra".into(), value);
                    self.documents.insert(
                        "/admin/realms/infra/clients/realm-management-uuid".into(),
                        json!({"id":"realm-management-uuid","clientId":"realm-management"}),
                    );
                    return (201, Value::Null);
                }
                let id = format!("internal-uuid-{}", self.documents.len());
                value["id"] = json!(id);
                if path.ends_with("/groups") {
                    value["path"] = json!(format!("/{}", value["name"].as_str().unwrap()));
                }
                let conflict = self
                    .conflict
                    .as_ref()
                    .is_some_and(|(expected, _)| path == expected);
                if conflict && self.conflict.as_ref().unwrap().1 {
                    value["publicClient"] = json!(true);
                    value["redirectUris"] = json!(["https://foreign.invalid/callback"]);
                }
                self.documents.insert(format!("{path}/{id}"), value);
                if conflict {
                    self.conflict = None;
                    (409, Value::Null)
                } else {
                    (201, Value::Null)
                }
            }
            "PUT" => {
                self.documents.insert(path.into(), request.body);
                (204, Value::Null)
            }
            _ => (405, Value::Null),
        }
    }
    fn mutations(&self) -> usize {
        self.requests
            .iter()
            .filter(|r| r.method != "GET" && !r.target.contains("/protocol/openid-connect/token"))
            .count()
    }
    fn document(&self, collection: &str, key: &str, value: &str) -> (&String, &Value) {
        self.documents
            .iter()
            .find(|(path, v)| path.starts_with(collection) && v[key].as_str() == Some(value))
            .unwrap()
    }
}
struct Server {
    url: String,
    ca: Vec<u8>,
    state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Server {
    async fn new(state: State) -> Self {
        let certificate = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.cert.der().clone()],
                PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let ca = certificate.cert.pem().into_bytes();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let state = Arc::new(Mutex::new(state));
        let captured = state.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (socket,_) = accepted.unwrap();
                        let acceptor = acceptor.clone(); let state = captured.clone();
                        connections.spawn(async move {
                            let Ok(mut stream) = acceptor.accept(socket).await else { return; };
                            let mut bytes = Vec::new(); let mut chunk = [0u8;4096];
                            let header_end = loop {
                                let n = stream.read(&mut chunk).await.unwrap(); if n == 0 { return; } bytes.extend_from_slice(&chunk[..n]);
                                if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") { break end + 4; }
                                assert!(bytes.len() < 65536);
                            };
                            let headers = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
                            let content_length = headers.lines().filter_map(|line| line.split_once(':')).find(|(key,_)| key.eq_ignore_ascii_case("content-length")).map(|(_,v)| v.trim().parse::<usize>().unwrap()).unwrap_or(0);
                            while bytes.len() < header_end + content_length { let n = stream.read(&mut chunk).await.unwrap(); if n == 0 { return; } bytes.extend_from_slice(&chunk[..n]); }
                            let mut start = headers.lines().next().unwrap().split_whitespace();
                            let method = start.next().unwrap().to_owned(); let target = start.next().unwrap().to_owned();
                            let authorization = headers.lines().filter_map(|l| l.split_once(':')).find(|(k,_)| k.eq_ignore_ascii_case("authorization")).map(|(_,v)| v.trim().to_owned());
                            let body = &bytes[header_end..header_end + content_length];
                            let body = serde_json::from_slice(body).unwrap_or_else(|_| json!(String::from_utf8_lossy(body)));
                            let (status,body) = state.lock().unwrap().respond(Request { method,target,body,authorization });
                            let body = if status == 204 || status == 201 { String::new() } else { body.to_string() };
                            let location = if status == 302 { "Location: https://untrusted.invalid/collect\r\n" } else { "" };
                            let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{location}\r\n{body}",body.len());
                            let _ = stream.write_all(response.as_bytes()).await; let _ = stream.shutdown().await;
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Self {
            url,
            ca,
            state,
            task,
        }
    }
    fn client(&self) -> Client {
        Client::new(
            &self.url,
            "infra",
            AdminAuth::ServiceAccount {
                client_id: "xenkeep-provisioner".into(),
                client_secret: SecretValue::new(b"protected-client-secret".to_vec()),
            },
            Some(&self.ca),
        )
        .unwrap()
    }
    fn grafana_client(&self) -> grafana::Client {
        grafana::Client::new(
            &self.url,
            "breakglass".into(),
            SecretValue::new(b"password".to_vec()),
            Some(&self.ca),
        )
        .unwrap()
    }
}
fn bootstrap_client(server: &Server) -> Client {
    Client::new(
        &server.url,
        "infra",
        AdminAuth::Bootstrap {
            username: "bootstrap-admin".into(),
            password: SecretValue::new(b"bootstrap-secret".to_vec()),
        },
        Some(&server.ca),
    )
    .unwrap()
}
fn resources() -> RealmResources {
    let mut clients = Vec::new();
    for (id, redirects) in [
        (
            "openbao",
            vec![
                "https://infra.example.test:8200/ui/vault/auth/oidc/oidc/callback",
                "http://localhost:8250/oidc/callback",
            ],
        ),
        (
            "xen-orchestra",
            vec!["https://xo.example.test/signin/oidc/callback"],
        ),
        (
            "grafana",
            vec!["https://obs.example.test/login/generic_oauth"],
        ),
        ("xenkeep", vec!["http://127.0.0.1:8400/oidc/callback"]),
        ("xenkeep-provisioner", vec![]),
    ] {
        clients.push(IdentityClient {
            client_id: id.into(),
            confidential: id != "xenkeep",
            redirect_uris: redirects.into_iter().map(str::to_owned).collect(),
            pkce_s256: id == "xenkeep",
            service_account: id == "xenkeep-provisioner",
            secret_path: (id != "xenkeep").then(|| SecretPath {
                mount: "custom-kv".into(),
                path: format!("deployment/keycloak/clients/{id}"),
            }),
        });
    }
    RealmResources {
        realm: "infra".into(),
        groups: vec![
            "infra-admins".into(),
            "infra-operators".into(),
            "infra-viewers".into(),
        ],
        clients,
        users: vec![IdentityUser {
            username: "operator".into(),
            email: "operator@example.test".into(),
            groups: vec!["infra-operators".into()],
            initial_password: SecretValue::new(b"first-login-password".to_vec()),
        }],
    }
}

#[tokio::test]
async fn repeat_reconciliation_preserves_secrets_passwords_and_exact_oidc_settings() {
    let server = Server::new(State::default()).await;
    let client = server.client();
    let desired = resources();
    let first = client.reconcile_realm(&desired).await.unwrap();
    let mutations = {
        let mut state = server.state.lock().unwrap();
        let (user_path, _) = state.document("/admin/realms/infra/users/", "username", "operator");
        let user_path = user_path.clone();
        let user = state.documents.get_mut(&user_path).unwrap();
        assert_eq!(user["credentials"][0]["temporary"], true);
        user["credentials"][0]["value"] = json!("user-chosen-password");
        user["requiredActions"] = json!([]);
        state.mutations()
    };
    let second = client.reconcile_realm(&desired).await.unwrap();
    assert_eq!(first.len(), 4);
    for (first, second) in first.iter().zip(&second) {
        assert_eq!(first.path, second.path);
        assert_eq!(
            first.value.expose_at_transport_boundary(),
            second.value.expose_at_transport_boundary()
        );
        assert_eq!(first.path.mount, "custom-kv");
    }
    {
        let state = server.state.lock().unwrap();
        assert_eq!(
            state.mutations(),
            mutations,
            "an ordinary repeat must issue no mutation"
        );
        let (_, user) = state.document("/admin/realms/infra/users/", "username", "operator");
        assert_eq!(user["credentials"][0]["value"], "user-chosen-password");
        assert_eq!(user["requiredActions"], json!([]));
        for configured in &desired.clients {
            let (path, actual) = state.document(
                "/admin/realms/infra/clients/",
                "clientId",
                &configured.client_id,
            );
            assert_eq!(actual["redirectUris"], json!(configured.redirect_uris));
            assert_eq!(actual["directAccessGrantsEnabled"], false);
            assert_eq!(actual["implicitFlowEnabled"], false);
            if configured.client_id == "xenkeep" {
                assert_eq!(actual["attributes"]["pkce.code.challenge.method"], "S256");
            }
            if configured.confidential {
                assert!(
                    state
                        .requests
                        .iter()
                        .any(|r| r.method == "GET" && r.target == format!("{path}/client-secret"))
                );
            }
        }
        let (_, mapper) = state.document("/admin/realms/infra/client-scopes/", "name", "groups");
        assert!(mapper["protocolMapper"].is_null());
        let mapper = state
            .documents
            .values()
            .find(|v| v["protocolMapper"] == "oidc-group-membership-mapper")
            .unwrap();
        assert_eq!(mapper["config"]["full.path"], "false");
        assert_eq!(mapper["config"]["id.token.claim"], "true");
        assert_eq!(mapper["config"]["access.token.claim"], "true");
        for claim in ["preferred_username", "email"] {
            assert!(
                state
                    .documents
                    .values()
                    .any(|v| v["config"]["claim.name"] == claim)
            );
        }
        assert!(
            !state
                .requests
                .iter()
                .any(|r| r.target.ends_with("/reset-password")
                    || (r.method == "POST" && r.target.ends_with("/client-secret")))
        );
        let role_names: BTreeSet<_> = state
            .role_mappings
            .values()
            .flatten()
            .map(|r| r["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            role_names,
            BTreeSet::from([
                "manage-realm",
                "manage-clients",
                "manage-users",
                "query-users",
                "query-groups",
                "query-clients"
            ])
        );
        let token = state
            .requests
            .iter()
            .find(|r| r.target.ends_with("/token"))
            .unwrap();
        assert!(
            token
                .body
                .as_str()
                .unwrap()
                .contains("grant_type=client_credentials")
        );
        assert!(
            state
                .requests
                .iter()
                .filter(|r| r.target.starts_with("/admin/"))
                .all(|r| r.authorization.as_deref() == Some("Bearer test-access-token"))
        );
    }
    assert!(client.user_exists("infra", "operator").await.unwrap());
    assert!(!client.user_exists("infra", "absent").await.unwrap());
    assert_eq!(
        client.authoritative_memberships("infra").await.unwrap()[0].groups,
        vec!["infra-operators"]
    );
}

#[tokio::test]
async fn user_drift_updates_profile_without_resetting_password_or_foreign_groups() {
    let server = Server::new(State::default()).await;
    let client = server.client();
    let mut desired = resources();
    client.reconcile_realm(&desired).await.unwrap();
    {
        let mut state = server.state.lock().unwrap();
        state.documents.insert(
            "/admin/realms/infra/groups/foreign".into(),
            json!({"id":"foreign","name":"foreign","path":"/foreign"}),
        );
        let (path, _) = state.document("/admin/realms/infra/users/", "username", "operator");
        let path = path.clone();
        state
            .memberships
            .get_mut(&path)
            .unwrap()
            .insert("foreign".into());
        state.documents.get_mut(&path).unwrap()["requiredActions"] = json!([]);
    }
    desired.users[0].email = "new@example.test".into();
    desired.users[0].groups = vec!["infra-viewers".into()];
    desired.users[0].initial_password = SecretValue::new(b"must-never-replace-password".to_vec());
    client.reconcile_realm(&desired).await.unwrap();
    let membership = client.authoritative_memberships("infra").await.unwrap();
    assert_eq!(membership[0].groups, vec!["foreign", "infra-viewers"]);
    let state = server.state.lock().unwrap();
    let update = state
        .requests
        .iter()
        .rev()
        .find(|r| r.method == "PUT" && r.body["username"] == "operator")
        .unwrap();
    assert!(update.body.get("credentials").is_none());
    assert_eq!(update.body["requiredActions"], json!([]));
    assert_eq!(update.body["email"], "new@example.test");
}

#[tokio::test]
async fn concurrent_create_is_compared_and_incompatible_client_is_not_overwritten() {
    let server = Server::new(State {
        conflict: Some(("/admin/realms/infra/groups".into(), false)),
        ..State::default()
    })
    .await;
    server.client().reconcile_realm(&resources()).await.unwrap();
    let server = Server::new(State {
        conflict: Some(("/admin/realms/infra/clients".into(), true)),
        ..State::default()
    })
    .await;
    assert!(matches!(
        server.client().reconcile_realm(&resources()).await,
        Err(Error::Conflict(_))
    ));
    let state = server.state.lock().unwrap();
    assert!(
        !state
            .requests
            .iter()
            .any(|r| r.method == "PUT" && r.target.starts_with("/admin/realms/infra/clients/"))
    );
    assert!(
        !state
            .requests
            .iter()
            .any(|r| r.target.ends_with("/client-secret"))
    );
}

#[tokio::test]
async fn forbidden_authentication_and_redirects_are_safe_and_never_retried() {
    for state in [
        State {
            deny_admin: true,
            ..State::default()
        },
        State {
            deny_auth: true,
            ..State::default()
        },
        State {
            redirect_admin: true,
            ..State::default()
        },
    ] {
        let server = Server::new(state).await;
        let error = server
            .client()
            .user_exists("infra", "operator")
            .await
            .unwrap_err();
        assert!(!error.to_string().contains("credential-test-sentinel"));
        assert!(!error.to_string().contains("protected-client-secret"));
        assert!(matches!(error, Error::Forbidden(_) | Error::Transport(_)));
        let state = server.state.lock().unwrap();
        assert_eq!(
            state
                .requests
                .iter()
                .filter(|r| r.target.ends_with("/token"))
                .count(),
            1
        );
        assert_eq!(state.mutations(), 0);
    }
}

#[tokio::test]
async fn memberships_paginate_and_disabled_users_have_no_entitlements() {
    let mut state = State::default();
    state.documents.insert(
        "/admin/realms/infra/groups/admin".into(),
        json!({"id":"admin","name":"infra-admins","path":"/infra-admins"}),
    );
    state.documents.insert(
        "/admin/realms/infra/groups/nested".into(),
        json!({"id":"nested","name":"infra-admins","path":"/foreign/infra-admins"}),
    );
    for index in 0..101 {
        let path = format!("/admin/realms/infra/users/user-{index:03}");
        state.documents.insert(path.clone(),json!({"id":format!("user-{index:03}"),"username":format!("human-{index}"),"enabled":index == 100}));
        state.memberships.insert(
            path,
            BTreeSet::from([if index == 100 {
                "nested".into()
            } else {
                "admin".into()
            }]),
        );
    }
    let server = Server::new(state).await;
    let memberships = server
        .client()
        .authoritative_memberships("infra")
        .await
        .unwrap();
    assert_eq!(memberships.len(), 101);
    assert!(
        memberships.iter().all(|m| m.groups.is_empty()),
        "disabled or nested same-name membership must not authorize root groups"
    );
    assert!(
        server
            .state
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|r| r.target.contains("first=100"))
    );
}

#[tokio::test]
async fn missing_scoped_roles_fail_closed_and_bootstrap_auth_is_master_only() {
    let server = Server::new(State {
        omit_role: true,
        ..State::default()
    })
    .await;
    let client = Client::new(
        &server.url,
        "infra",
        AdminAuth::Bootstrap {
            username: "bootstrap-admin".into(),
            password: SecretValue::new(b"temporary-bootstrap-password".to_vec()),
        },
        Some(&server.ca),
    )
    .unwrap();
    assert!(matches!(
        client.reconcile_realm(&resources()).await,
        Err(Error::UnsupportedCapability(_))
    ));
    let state = server.state.lock().unwrap();
    let token = &state.requests[0];
    assert_eq!(token.target, "/realms/master/protocol/openid-connect/token");
    assert!(token.body.as_str().unwrap().contains("grant_type=password"));
    assert!(
        !state
            .requests
            .iter()
            .any(|r| r.target.contains("/admin/realms/master"))
    );
}

#[tokio::test]
async fn invalid_redirects_groups_and_cross_realm_requests_do_not_reach_transport() {
    let server = Server::new(State::default()).await;
    let client = server.client();
    let mut desired = resources();
    desired.clients[0].redirect_uris = vec!["https://foreign.invalid/*".into()];
    assert!(matches!(
        client.reconcile_realm(&desired).await,
        Err(Error::InvalidConfig(_))
    ));
    let mut desired = resources();
    desired.users[0].groups = vec!["unconfigured-admin".into()];
    assert!(matches!(
        client.reconcile_realm(&desired).await,
        Err(Error::InvalidConfig(_))
    ));
    assert!(matches!(
        client.user_exists("master", "operator").await,
        Err(Error::Forbidden(_))
    ));
    assert!(matches!(
        client.logout_subject("master", "subject-1").await,
        Err(Error::Forbidden(_))
    ));
    assert!(server.state.lock().unwrap().requests.is_empty());
    assert!(
        Client::new(
            "http://localhost:8080",
            "infra",
            AdminAuth::Bootstrap {
                username: "admin".into(),
                password: SecretValue::new(b"password".to_vec())
            },
            None
        )
        .is_err()
    );
}

#[tokio::test]
async fn first_run_user_lookup_distinguishes_missing_realm_from_forbidden() {
    let server = Server::new(State::default()).await;
    assert!(
        !server
            .client()
            .user_exists("infra", "operator")
            .await
            .unwrap()
    );
    let state = server.state.lock().unwrap();
    assert_eq!(state.mutations(), 0);
    assert!(!state.requests.iter().any(|r| r.target.contains("/users")));
}

#[tokio::test]
async fn discovery_needs_no_credentials_and_validates_issuer() {
    let server = Server::new(State::default()).await;
    let path = "/realms/infra/.well-known/openid-configuration";
    for (status, body, expected) in [
        (
            200,
            json!({"issuer": format!("{}/realms/infra", server.url)}),
            true,
        ),
        (
            200,
            json!({"issuer": "https://foreign.invalid/realms/infra"}),
            false,
        ),
        (503, Value::Null, false),
    ] {
        server
            .state
            .lock()
            .unwrap()
            .replies
            .insert(("GET".into(), path.into()), (status, body));
        assert_eq!(
            discovery_ready(&server.url, "infra", Some(&server.ca))
                .await
                .unwrap(),
            expected
        );
        assert_eq!(server.client().discovery_ready().await.unwrap(), expected);
    }
    let state = server.state.lock().unwrap();
    assert!(
        state
            .requests
            .iter()
            .all(|r| r.authorization.is_none() && r.target == path)
    );
}

#[tokio::test]
async fn subject_logout_accepts_only_no_content_or_missing_user() {
    let path = "/admin/realms/infra/users/subject-1/logout";
    for status in [204, 404, 200, 201, 409, 403, 500] {
        let server = Server::new(State {
            replies: BTreeMap::from([(("POST".into(), path.into()), (status, json!({})))]),
            ..State::default()
        })
        .await;
        let result = server.client().logout_subject("infra", "subject-1").await;
        if matches!(status, 204 | 404) {
            result.unwrap();
        } else if status == 403 {
            assert!(matches!(result, Err(Error::Forbidden(_))));
        } else {
            assert!(result.is_err());
        }
        let state = server.state.lock().unwrap();
        assert_eq!(state.requests.len(), 2);
        let logout = &state.requests[1];
        assert_eq!(logout.method, "POST");
        assert_eq!(logout.target, path);
        assert_eq!(
            logout.authorization.as_deref(),
            Some("Bearer test-access-token")
        );
    }
}
#[tokio::test]
async fn bootstrap_admin_deletion_is_exact_idempotent_and_bootstrap_only() {
    let user_path = "/admin/realms/master/users/bootstrap-user";
    let lookup = "/admin/realms/master/users?username=bootstrap-admin&exact=true";
    for status in [204, 404] {
        let server = Server::new(State {
            documents: BTreeMap::from([(
                user_path.into(),
                json!({"id":"bootstrap-user","username":"bootstrap-admin"}),
            )]),
            replies: BTreeMap::from([(("DELETE".into(), user_path.into()), (status, Value::Null))]),
            ..State::default()
        })
        .await;
        bootstrap_client(&server)
            .remove_bootstrap_admin()
            .await
            .unwrap();
        let state = server.state.lock().unwrap();
        assert_eq!(state.requests.len(), 3);
        assert_eq!(state.requests[1].method, "GET");
        assert_eq!(state.requests[1].target, lookup);
        assert_eq!(state.requests[2].method, "DELETE");
        assert_eq!(state.requests[2].target, user_path);
        assert!(state.requests[1..]
            .iter()
            .all(|request| request.authorization.as_deref() == Some("Bearer test-access-token")));
    }

    let server = Server::new(State::default()).await;
    bootstrap_client(&server)
        .remove_bootstrap_admin()
        .await
        .unwrap();
    {
        let state = server.state.lock().unwrap();
        assert_eq!(state.requests.len(), 2);
        assert_eq!(state.requests[1].method, "GET");
    }

    let error = server.client().remove_bootstrap_admin().await.unwrap_err();
    assert!(matches!(error, Error::Forbidden(_)));
    assert_eq!(server.state.lock().unwrap().requests.len(), 2);
}

fn membership(username: &str, groups: &[&str]) -> Membership {
    Membership {
        subject_id: format!("subject-{username}"),
        username: username.into(),
        groups: groups.iter().map(|g| (*g).into()).collect(),
    }
}

#[tokio::test]
async fn grafana_revokes_removed_users_and_reconciles_highest_role_before_logout() {
    let mut state = State::default();
    for (username, id, disabled) in [
        ("removed", 1, false),
        ("admin", 2, true),
        ("operator", 3, false),
        ("viewer", 4, false),
    ] {
        state.replies.insert(
            (
                "GET".into(),
                format!("/api/users/lookup?loginOrEmail={username}"),
            ),
            (200, json!({"id": id, "isDisabled": disabled})),
        );
    }
    state.replies.insert(
        (
            "GET".into(),
            "/api/users/lookup?loginOrEmail=missing%2Buser".into(),
        ),
        (404, Value::Null),
    );
    let writes = [
        ("POST", "/api/admin/users/1/disable", Value::Null),
        ("POST", "/api/admin/users/2/enable", Value::Null),
        ("PATCH", "/api/org/users/2", json!({"role":"Admin"})),
        ("POST", "/api/admin/users/2/logout", Value::Null),
        ("PATCH", "/api/org/users/3", json!({"role":"Editor"})),
        ("POST", "/api/admin/users/3/logout", Value::Null),
        ("PATCH", "/api/org/users/4", json!({"role":"Viewer"})),
        ("POST", "/api/admin/users/4/logout", Value::Null),
    ];
    for (method, path, _) in &writes {
        state.replies.insert(
            ((*method).into(), (*path).into()),
            (200, json!({"message":"ok"})),
        );
    }
    let server = Server::new(state).await;
    let memberships = vec![
        membership("breakglass", &[]),
        membership("unchanged", &[]),
        membership("missing+user", &[]),
        membership("removed", &["foreign-group"]),
        membership(
            "admin",
            &["infra-viewers", "infra-operators", "infra-admins"],
        ),
        membership("operator", &["infra-viewers", "infra-operators"]),
        membership("viewer", &["infra-viewers"]),
    ];
    let changed: Vec<_> = memberships
        .iter()
        .filter(|m| m.username != "unchanged")
        .map(|m| m.subject_id.clone())
        .collect();
    server
        .grafana_client()
        .reconcile_human_access(&memberships, &changed)
        .await
        .unwrap();
    let state = server.state.lock().unwrap();
    assert!(
        state
            .requests
            .iter()
            .all(|r| r.authorization.as_deref() == Some("Basic YnJlYWtnbGFzczpwYXNzd29yZA=="))
    );
    let lookups: Vec<_> = state
        .requests
        .iter()
        .filter(|r| r.method == "GET")
        .map(|r| r.target.as_str())
        .collect();
    assert_eq!(
        lookups,
        [
            "/api/users/lookup?loginOrEmail=missing%2Buser",
            "/api/users/lookup?loginOrEmail=removed",
            "/api/users/lookup?loginOrEmail=admin",
            "/api/users/lookup?loginOrEmail=operator",
            "/api/users/lookup?loginOrEmail=viewer",
        ]
    );
    let mutations: Vec<_> = state
        .requests
        .iter()
        .filter(|r| r.method != "GET")
        .map(|r| {
            (
                r.method.as_str(),
                r.target.as_str(),
                if r.body == json!("") {
                    Value::Null
                } else {
                    r.body.clone()
                },
            )
        })
        .collect();
    assert_eq!(mutations, writes);
}

#[tokio::test]
async fn grafana_admin_errors_fail_closed_without_following_redirects() {
    for writing in [false, true] {
        for status in [401, 403, 404, 500, 302] {
            let mut state = State::default();
            let lookup = (
                "GET".into(),
                "/api/users/lookup?loginOrEmail=removed".into(),
            );
            if writing {
                state
                    .replies
                    .insert(lookup, (200, json!({"id":1,"isDisabled":false})));
                state.replies.insert(
                    ("POST".into(), "/api/admin/users/1/disable".into()),
                    (status, Value::Null),
                );
            } else {
                state.replies.insert(lookup, (status, Value::Null));
            }
            let server = Server::new(state).await;
            let result = server
                .grafana_client()
                .reconcile_human_access(&[membership("removed", &[])], &["subject-removed".into()])
                .await;
            match status {
                401 | 403 => assert!(matches!(result, Err(Error::Forbidden(_)))),
                404 if !writing => result.unwrap(),
                _ => assert!(matches!(result, Err(Error::Transport(message))
                    if message == format!("Grafana admin API HTTP {status}"))),
            }
            assert_eq!(
                server.state.lock().unwrap().requests.len(),
                if writing { 2 } else { 1 }
            );
        }
    }
}

#[test]
fn grafana_rejects_insecure_or_credential_bearing_origins() {
    for base in [
        "http://localhost:3000",
        "https://admin:password@localhost",
        "https://localhost/subpath",
        "https://localhost?query",
        "https://localhost#fragment",
    ] {
        assert!(matches!(
            grafana::Client::new(
                base,
                "breakglass".into(),
                SecretValue::new(b"password".to_vec()),
                None
            ),
            Err(Error::InvalidConfig(_))
        ));
    }
}
