use reqwest::{
    Method, StatusCode,
    header::{HeaderMap, HeaderValue},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use url::Url;
use xenkeep_core::{backend::SecretBackend, *};

pub struct VaultClient {
    pub(crate) http: reqwest::Client,
    pub(crate) addr: Url,
    pub(crate) token: SecretValue,
    pub(crate) mount: String,
    pub(crate) prefix: String,
    pub(crate) ca_bundle: Option<Vec<u8>>,
}

pub(crate) fn invalid() -> Error {
    Error::InvalidConfig("invalid secrets request".into())
}
pub(crate) fn malformed() -> Error {
    Error::Transport("invalid secrets response".into())
}
pub(crate) fn text(secret: &SecretValue) -> Result<&str> {
    std::str::from_utf8(secret.expose_at_transport_boundary()).map_err(|_| invalid())
}
pub(crate) fn string(value: &Value, key: &str) -> Result<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(malformed)
}
pub(crate) fn segments(path: &str) -> Result<Vec<&str>> {
    let parts: Vec<_> = path.split('/').collect();
    if parts.iter().any(|p| {
        p.is_empty()
            || *p == "."
            || *p == ".."
            || p.starts_with('-')
            || p.ends_with('-')
            || !p
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_'))
    }) {
        return Err(invalid());
    }
    Ok(parts)
}
#[derive(Default)]
struct RawOptions<'a> {
    body: Option<Value>,
    token: Option<&'a SecretValue>,
    wrap: bool,
    bytes: Option<&'a [u8]>,
    expected_bad_request: Option<&'a [&'a str]>,
}
impl VaultClient {
    pub fn new(
        addr: &str,
        token: SecretValue,
        ca_pem: Option<&[u8]>,
        kv_mount: &str,
        kv_prefix: &str,
    ) -> Result<Self> {
        Self::new_with_timeout(
            addr,
            token,
            ca_pem,
            kv_mount,
            kv_prefix,
            Duration::from_secs(30),
        )
    }

    pub fn new_with_timeout(
        addr: &str,
        token: SecretValue,
        ca_pem: Option<&[u8]>,
        kv_mount: &str,
        kv_prefix: &str,
        timeout: Duration,
    ) -> Result<Self> {
        let addr = Url::parse(addr).map_err(|_| invalid())?;
        if addr.scheme() != "https"
            || addr.host_str().is_none()
            || !addr.username().is_empty()
            || addr.password().is_some()
            || addr.query().is_some()
            || addr.fragment().is_some()
            || addr.path() != "/"
            || timeout.is_zero()
        {
            return Err(invalid());
        }
        segments(kv_mount)?;
        segments(kv_prefix)?;
        let mut builder = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(pem) = ca_pem {
            for cert in reqwest::Certificate::from_pem_bundle(pem).map_err(|_| invalid())? {
                builder = builder.add_root_certificate(cert);
            }
        }
        Ok(Self {
            http: builder.build().map_err(|_| malformed())?,
            addr,
            token,
            mount: kv_mount.into(),
            prefix: kv_prefix.into(),
            ca_bundle: ca_pem.map(|pem| pem.to_vec()),
        })
    }

    /// Rebuild this authenticated client with an operation-specific bounded request timeout.
    pub fn with_timeout(self, timeout: Duration) -> Result<Self> {
        let Self {
            addr,
            token,
            mount,
            prefix,
            ca_bundle,
            ..
        } = self;
        Self::new_with_timeout(
            addr.as_str(),
            token,
            ca_bundle.as_deref(),
            &mount,
            &prefix,
            timeout,
        )
    }
    /// Return the backend's authenticated cluster identity from its standard health endpoint.
    pub async fn cluster_id(&self) -> Result<String> {
        let health = self.api(Method::GET, &["sys", "health"], None).await?;
        let health = health.get("data").unwrap_or(&health);
        string(health, "cluster_id")
    }
    fn url(&self, path: &[&str]) -> Result<Url> {
        if path
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == ".." || p.chars().any(char::is_control))
        {
            return Err(invalid());
        }
        let mut url = self.addr.clone();
        url.path_segments_mut()
            .map_err(|_| invalid())?
            .clear()
            .push("v1")
            .extend(path);
        Ok(url)
    }
    pub(crate) async fn raw(
        &self,
        method: Method,
        path: &[&str],
        body: Option<Value>,
        token: Option<&SecretValue>,
        wrap: bool,
        bytes: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.raw_inner(
            method,
            path,
            RawOptions {
                body,
                token,
                wrap,
                bytes,
                ..RawOptions::default()
            },
        )
        .await
    }
    pub(crate) async fn raw_optional_bad_request(
        &self,
        method: Method,
        path: &[&str],
        expected_errors: &[&str],
    ) -> Result<Option<Vec<u8>>> {
        if method != Method::GET && method.as_str() != "LIST" {
            return Err(invalid());
        }
        self.raw_inner(
            method,
            path,
            RawOptions {
                expected_bad_request: Some(expected_errors),
                ..RawOptions::default()
            },
        )
        .await
    }
    async fn raw_inner(
        &self,
        method: Method,
        path: &[&str],
        options: RawOptions<'_>,
    ) -> Result<Option<Vec<u8>>> {
        let RawOptions {
            body,
            token,
            wrap,
            bytes,
            expected_bad_request,
        } = options;
        let writing = method != Method::GET && method.as_str() != "LIST";
        let large_snapshot_response =
            method == Method::GET && path == ["sys", "storage", "raft", "snapshot"];
        let mut headers = HeaderMap::new();
        let mut auth =
            HeaderValue::from_str(text(token.unwrap_or(&self.token))?).map_err(|_| invalid())?;
        auth.set_sensitive(true);
        headers.insert("X-Vault-Token", auth);
        if wrap {
            headers.insert("X-Vault-Wrap-TTL", HeaderValue::from_static("10m"));
        }
        let mut request = self.http.request(method, self.url(path)?).headers(headers);
        if let Some(body) = body {
            request = request.json(&body);
        }
        if let Some(bytes) = bytes {
            request = request.body(bytes.to_vec());
        }
        let mut response = request.send().await.map_err(|e| {
            if writing && !e.is_connect() {
                Error::AmbiguousOutcome("secrets write; reconcile before retry".into())
            } else if e.is_timeout() {
                Error::Timeout("secrets request".into())
            } else {
                Error::Transport("secrets request failed".into())
            }
        })?;
        let status = response.status();
        match status {
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => {
                return Err(Error::Forbidden("secrets API authorization".into()));
            }
            StatusCode::NOT_FOUND => return Ok(None),
            StatusCode::SERVICE_UNAVAILABLE => {
                return Err(Error::Sealed("check seal status".into()));
            }
            StatusCode::BAD_REQUEST if expected_bad_request.is_some() => {}
            StatusCode::BAD_REQUEST | StatusCode::CONFLICT => {
                return Err(Error::Conflict(format!(
                    "secrets API rejected {} with HTTP {}",
                    path.join("/"),
                    status.as_u16()
                )));
            }
            status if !status.is_success() => {
                return Err(if writing && status.is_server_error() {
                    Error::AmbiguousOutcome("secrets write returned server failure".into())
                } else {
                    Error::Transport("secrets API unsuccessful status".into())
                });
            }
            _ => {}
        }
        let mut output = Vec::new();
        let response_limit = if expected_bad_request.is_some() {
            64 * 1024
        } else if large_snapshot_response {
            256 * 1024 * 1024
        } else {
            64 * 1024 * 1024
        };
        while let Some(chunk) = response.chunk().await.map_err(|_| {
            if writing {
                Error::AmbiguousOutcome("secrets response lost after write".into())
            } else {
                malformed()
            }
        })? {
            if output.len().saturating_add(chunk.len()) > response_limit {
                return Err(malformed());
            }
            output.extend_from_slice(&chunk);
        }
        if status == StatusCode::BAD_REQUEST {
            let is_expected_missing =
                serde_json::from_slice::<Value>(&output)
                    .ok()
                    .is_some_and(|value| {
                        value["errors"].as_array().is_some_and(|errors| {
                            errors.len() == 1
                                && errors[0].as_str().is_some_and(|error| {
                                    expected_bad_request
                                        .is_some_and(|expected| expected.contains(&error))
                                })
                        })
                    });
            if is_expected_missing {
                return Ok(None);
            }
            return Err(Error::Conflict(format!(
                "secrets API rejected {} with HTTP {}",
                path.join("/"),
                status.as_u16()
            )));
        }
        Ok(Some(output))
    }
    pub(crate) async fn api(
        &self,
        method: Method,
        path: &[&str],
        body: Option<Value>,
    ) -> Result<Value> {
        let writing = method != Method::GET && method.as_str() != "LIST";
        let bytes = self
            .raw(method, path, body, None, false, None)
            .await?
            .ok_or_else(|| Error::Conflict("secrets resource missing".into()))?;
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes).map_err(|_| {
            if writing {
                Error::AmbiguousOutcome(
                    "secrets write response could not be decoded; reconcile before retry".into(),
                )
            } else {
                malformed()
            }
        })
    }
    pub async fn ensure_mount(&self, mount: &str, kind: &str, kv_v2: bool) -> Result<()> {
        let mounts = self.api(Method::GET, &["sys", "mounts"], None).await?;
        if let Some(existing) = mounts["data"].get(format!("{mount}/")) {
            if existing["type"] != kind || (kv_v2 && existing["options"]["version"] != "2") {
                return Err(Error::Conflict(
                    "incompatible existing secrets mount".into(),
                ));
            }
            return Ok(());
        }
        let mut path = vec!["sys", "mounts"];
        path.extend(segments(mount)?);
        self.api(
            Method::POST,
            &path,
            Some(json!({"type":kind,"options":if kv_v2 {json!({"version":"2"})} else {json!({})}})),
        )
        .await?;
        Ok(())
    }
    pub async fn ensure_approle(&self) -> Result<()> {
        let auth = self.api(Method::GET, &["sys", "auth"], None).await?;
        if let Some(existing) = auth["data"].get("approle/") {
            if existing["type"] != "approle" {
                return Err(Error::Conflict("incompatible existing AppRole auth".into()));
            }
        } else {
            self.api(
                Method::POST,
                &["sys", "auth", "approle"],
                Some(json!({"type":"approle"})),
            )
            .await?;
        }
        Ok(())
    }
    pub async fn put_policy(&self, name: &str, policy: &str) -> Result<()> {
        self.api(
            Method::PUT,
            &["sys", "policies", "acl", name],
            Some(json!({"policy":policy})),
        )
        .await?;
        Ok(())
    }
    fn kv_path<'a>(&'a self, path: &'a SecretPath, category: &'a str) -> Result<Vec<&'a str>> {
        let mut result = segments(&path.mount)?;
        result.push(category);
        result.extend(segments(&path.path)?);
        Ok(result)
    }
    pub async fn kv_delete_all(&self, path: &SecretPath) -> Result<()> {
        self.api(Method::DELETE, &self.kv_path(path, "metadata")?, None)
            .await
            .or_else(ignore_missing)?;
        Ok(())
    }
    fn state_path(&self, vm: &VmId) -> SecretPath {
        SecretPath {
            mount: self.mount.clone(),
            path: format!("{}/state/enrollments/{}", self.prefix, vm.0),
        }
    }
    async fn ledger(&self, vm: &VmId) -> Result<KvEntry> {
        self.kv_read(&self.state_path(vm))
            .await?
            .ok_or_else(|| Error::Conflict("machine enrollment ledger absent".into()))
    }
    async fn patch_ledger(&self, vm: &VmId, fields: BTreeMap<String, SecretValue>) -> Result<()> {
        let version = self
            .kv_read(&self.state_path(vm))
            .await?
            .map_or(0, |e| e.version);
        self.kv_patch(&self.state_path(vm), version, &fields)
            .await?;
        Ok(())
    }
    pub async fn ssh_ca_public_key(&self) -> Result<String> {
        let value = self
            .api(Method::GET, &["ssh-client-signer", "config", "ca"], None)
            .await?;
        string(&value["data"], "public_key")
    }
    pub(crate) async fn ssh_ca_configured(&self) -> Result<bool> {
        Ok(self
            .raw_optional_bad_request(
                Method::GET,
                &["ssh-client-signer", "config", "ca"],
                &[
                    "no default issuer currently configured",
                    "keys haven't been configured yet",
                ],
            )
            .await?
            .is_some())
    }
    pub async fn pki_ca_pem(&self) -> Result<String> {
        let bytes = self
            .raw(
                Method::GET,
                &["pki_int", "ca", "pem"],
                None,
                None,
                false,
                None,
            )
            .await?
            .ok_or_else(malformed)?;
        String::from_utf8(bytes).map_err(|_| malformed())
    }
    pub async fn unwrap_secret_id(
        &self,
        wrapper: &SecretValue,
        expected_path: &str,
    ) -> Result<(SecretValue, SecretIdAccessor)> {
        let lookup = self
            .raw(
                Method::POST,
                &["sys", "wrapping", "lookup"],
                Some(json!({})),
                Some(wrapper),
                false,
                None,
            )
            .await?
            .ok_or_else(malformed)?;
        let lookup: Value = serde_json::from_slice(&lookup).map_err(|_| malformed())?;
        if lookup["data"]["creation_path"] != expected_path {
            return Err(Error::Forbidden("wrapping creation path mismatch".into()));
        }
        let response = self
            .raw(
                Method::POST,
                &["sys", "wrapping", "unwrap"],
                Some(json!({})),
                Some(wrapper),
                false,
                None,
            )
            .await?
            .ok_or_else(malformed)?;
        let value: Value = serde_json::from_slice(&response).map_err(|_| malformed())?;
        Ok((
            SecretValue::new(string(&value["data"], "secret_id")?.into_bytes()),
            SecretIdAccessor(string(&value["data"], "secret_id_accessor")?),
        ))
    }
    pub async fn approle_login(
        &self,
        role_id: &str,
        secret_id: &SecretValue,
    ) -> Result<(SecretValue, TokenAccessor)> {
        let value = self
            .api(
                Method::POST,
                &["auth", "approle", "login"],
                Some(json!({"role_id":role_id,"secret_id":text(secret_id)?})),
            )
            .await?;
        Ok((
            SecretValue::new(string(&value["auth"], "client_token")?.into_bytes()),
            TokenAccessor(string(&value["auth"], "accessor")?),
        ))
    }
    pub async fn renew_self(&self) -> Result<SecretValue> {
        let value = self.api(Method::POST, &["auth", "token", "renew-self"], Some(json!({"increment":"720h"}))).await
            .map_err(|error| match error {
                Error::Forbidden(_) => Error::Forbidden("operator token expired or is not renewable; recover credential custody before provisioning".into()),
                other => other,
            })?;
        if value["auth"]["renewable"] != true
            || value["auth"]["lease_duration"].as_u64().unwrap_or(0) == 0
        {
            return Err(Error::Forbidden(
                "operator token renewal returned no renewable lease".into(),
            ));
        }
        let token = string(&value["auth"], "client_token")?;
        if token.is_empty() {
            return Err(malformed());
        }
        Ok(SecretValue::new(token.into_bytes()))
    }
}

impl SecretBackend for VaultClient {
    async fn seal_status(&self) -> Result<SealStatus> {
        parse_seal(&self.api(Method::GET, &["sys", "seal-status"], None).await?)
    }
    async fn bootstrap(&self, request: &BootstrapRequest) -> Result<BootstrapOutput> {
        crate::bootstrap::initialize(self, request).await
    }
    async fn unseal(&self, share: &SecretValue) -> Result<SealStatus> {
        parse_seal(
            &self
                .api(
                    Method::POST,
                    &["sys", "unseal"],
                    Some(json!({"key":text(share)?})),
                )
                .await?,
        )
    }
    async fn kv_read(&self, path: &SecretPath) -> Result<Option<KvEntry>> {
        let Some(bytes) = self
            .raw(
                Method::GET,
                &self.kv_path(path, "data")?,
                None,
                None,
                false,
                None,
            )
            .await?
        else {
            return Ok(None);
        };
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        let data = &value["data"];
        let version = data["metadata"]["version"].as_u64().ok_or_else(malformed)?;
        let fields = data["data"]
            .as_object()
            .ok_or_else(malformed)?
            .iter()
            .map(|(key, value)| {
                let value = if let Some(s) = value.as_str() {
                    s.as_bytes().to_vec()
                } else {
                    serde_json::to_vec(value).map_err(|_| malformed())?
                };
                Ok((key.clone(), SecretValue::new(value)))
            })
            .collect::<Result<_>>()?;
        Ok(Some(KvEntry { version, fields }))
    }
    async fn kv_patch(
        &self,
        path: &SecretPath,
        expected_version: u64,
        fields: &BTreeMap<String, SecretValue>,
    ) -> Result<u64> {
        let current = self
            .raw(
                Method::GET,
                &self.kv_path(path, "data")?,
                None,
                None,
                false,
                None,
            )
            .await?;
        let current: Value = current
            .map(|bytes| serde_json::from_slice(&bytes).map_err(|_| malformed()))
            .transpose()?
            .unwrap_or(Value::Null);
        if current["data"]["metadata"]["version"].as_u64().unwrap_or(0) != expected_version {
            return Err(Error::Conflict("KV CAS version changed".into()));
        }
        let mut data = current["data"]["data"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        for (key, value) in fields {
            data.insert(key.clone(), json!(text(value)?));
        }
        let response = self
            .api(
                Method::POST,
                &self.kv_path(path, "data")?,
                Some(json!({"options":{"cas":expected_version},"data":data})),
            )
            .await?;
        response["data"]["version"].as_u64().ok_or_else(malformed)
    }
    async fn find_machine_enrollment(
        &self,
        request_marker: &str,
    ) -> Result<Option<MachineEnrollment>> {
        let Some(ledger) = self
            .kv_read(&self.state_path(&VmId(request_marker.into())))
            .await?
        else {
            return Ok(None);
        };
        if ledger
            .fields
            .get("bound_vm")
            .is_some_and(|v| !v.expose_at_transport_boundary().is_empty())
        {
            return Ok(None);
        }
        if ledger
            .fields
            .get("phase")
            .map(|v| v.expose_at_transport_boundary())
            != Some(b"active".as_slice())
        {
            return Ok(None);
        }
        let field = |key: &str| -> Result<String> {
            Ok(text(ledger.fields.get(key).ok_or_else(malformed)?)?.to_owned())
        };
        let vm_name = field("vm_name")?;
        let token = SecretValue::new(field("pending_wrapper")?.into_bytes());
        let lookup = self
            .raw(
                Method::POST,
                &["sys", "wrapping", "lookup"],
                Some(json!({})),
                Some(&token),
                false,
                None,
            )
            .await?
            .ok_or_else(malformed)?;
        let value: Value = serde_json::from_slice(&lookup).map_err(|_| malformed())?;
        Ok(Some(MachineEnrollment {
            request_marker: request_marker.into(),
            role_id: field("role_id")?,
            wrapping_token: token,
            wrapping_accessor: WrappingTokenAccessor(field("wrapping_accessor")?),
            wrapping_creation_path: format!(
                "auth/approle/role/{}/secret-id",
                machine_role(&vm_name)
            ),
            expires_in: Duration::from_secs(
                value["data"]["creation_ttl"]
                    .as_u64()
                    .ok_or_else(malformed)?,
            ),
        }))
    }
    async fn machine_vm_by_request_marker(
        &self,
        request_marker: &str,
    ) -> Result<Option<ManagedVm>> {
        let Some(ledger) = self
            .kv_read(&self.state_path(&VmId(request_marker.into())))
            .await?
        else {
            return Ok(None);
        };
        let Some(value) = ledger.fields.get("bound_vm") else {
            return Ok(None);
        };
        if value.expose_at_transport_boundary().is_empty() {
            return Ok(None);
        }
        serde_json::from_slice(value.expose_at_transport_boundary())
            .map(Some)
            .map_err(|_| malformed())
    }
    async fn bind_machine(&self, vm: &ManagedVm) -> Result<()> {
        let marker = &vm.ownership.request_marker;
        if enrollment_marker(&vm.ownership.deployment, &vm.name) != *marker {
            return Err(invalid());
        }
        let mut source = self.ledger(&VmId(marker.clone())).await?;
        let already_bound = if let Some(bound) = source
            .fields
            .get("bound_vm")
            .filter(|value| !value.expose_at_transport_boundary().is_empty())
        {
            let saved: ManagedVm = serde_json::from_slice(bound.expose_at_transport_boundary())
                .map_err(|_| malformed())?;
            if !same_machine_identity(&saved, vm) {
                return Err(Error::Conflict(
                    "enrollment is bound to a different VM identity".into(),
                ));
            }
            true
        } else {
            false
        };
        if !already_bound
            && source
                .fields
                .get("phase")
                .map(|value| value.expose_at_transport_boundary())
                != Some(b"active".as_slice())
        {
            return Err(Error::Conflict(
                "enrollment is not active for binding".into(),
            ));
        }
        if !already_bound {
            let encoded = serde_json::to_vec(vm).map_err(|_| invalid())?;
            self.kv_patch(
                &self.state_path(&VmId(marker.clone())),
                source.version,
                &BTreeMap::from([("bound_vm".into(), SecretValue::new(encoded.clone()))]),
            )
            .await?;
            source
                .fields
                .insert("bound_vm".into(), SecretValue::new(encoded));
        }
        if let Some(mut existing) = self.kv_read(&self.state_path(&vm.id)).await? {
            if let Some(bound) = existing.fields.get("bound_vm") {
                let saved: ManagedVm = serde_json::from_slice(bound.expose_at_transport_boundary())
                    .map_err(|_| malformed())?;
                if !same_machine_identity(&saved, vm) {
                    return Err(Error::Conflict(
                        "VM already bound to another identity".into(),
                    ));
                }
            }
            if existing
                .fields
                .get("marker")
                .is_some_and(|value| value.expose_at_transport_boundary() != marker.as_bytes())
            {
                return Err(Error::Conflict(
                    "VM already bound to another enrollment".into(),
                ));
            }
            let mut changed = false;
            for (key, value) in source.fields {
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    existing.fields.entry(key)
                {
                    entry.insert(value);
                    changed = true;
                }
            }
            if changed {
                self.kv_patch(&self.state_path(&vm.id), existing.version, &existing.fields)
                    .await?;
            }
        } else {
            self.kv_patch(&self.state_path(&vm.id), 0, &source.fields)
                .await?;
        }
        Ok(())
    }
    async fn begin_machine_creation(&self, marker: &str) -> Result<()> {
        if marker.len() != 64 || !marker.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let id = VmId(marker.into());
        let ledger = self.ledger(&id).await?;
        if ledger
            .fields
            .get("marker")
            .map(|value| value.expose_at_transport_boundary())
            != Some(marker.as_bytes())
            || ledger
                .fields
                .get("phase")
                .map(|value| value.expose_at_transport_boundary())
                != Some(b"active".as_slice())
            || ledger
                .fields
                .get("bound_vm")
                .is_some_and(|value| !value.expose_at_transport_boundary().is_empty())
            || ledger
                .fields
                .get("clone_attempted")
                .is_some_and(|value| value.expose_at_transport_boundary() == b"true")
        {
            return Err(Error::Conflict(
                "pending enrollment cannot be replayed for VM creation".into(),
            ));
        }
        self.kv_patch(
            &self.state_path(&id),
            ledger.version,
            &BTreeMap::from([("clone_attempted".into(), SecretValue::new(b"true".to_vec()))]),
        )
        .await?;
        Ok(())
    }
    async fn rotate_machine_secret_id(&self, vm: &ManagedVm) -> Result<bool> {
        let marker = &vm.ownership.request_marker;
        if marker.len() != 64
            || !marker.bytes().all(|byte| byte.is_ascii_hexdigit())
            || enrollment_marker(&vm.ownership.deployment, &vm.name) != *marker
            || !self
                .machine_vm_by_request_marker(marker)
                .await?
                .is_some_and(|bound| same_machine_identity(&bound, vm))
        {
            return Err(Error::Conflict(
                "credential rotation requires the exact bound VM identity".into(),
            ));
        }
        let path = SecretPath {
            mount: self.mount.clone(),
            path: format!("{}/state/vms/{marker}", self.prefix),
        };
        let Some(state) = self.kv_read(&path).await? else {
            return Err(Error::Conflict("machine state ledger absent".into()));
        };
        let field = |entry: &KvEntry, key: &str| -> Result<Option<String>> {
            match entry.fields.get(key) {
                Some(value) => Ok(Some(text(value)?.to_owned())),
                None => Ok(None),
            }
        };
        if field(&state, "phase")?.as_deref() != Some("active") {
            return Err(Error::Conflict(
                "machine is not active for credential rotation".into(),
            ));
        }
        let vm_name = field(&state, "vm_name")?.ok_or_else(malformed)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid())?
            .as_secs();
        let request_id = field(&state, "rotation_request")?.filter(|value| !value.is_empty());
        if let Some(request_id) = request_id {
            let phase = field(&state, "rotation_phase")?.unwrap_or_default();
            let acknowledged =
                field(&state, "rotation_ack")?.as_deref() == Some(request_id.as_str());
            if phase == "preparing" {
                let started = field(&state, "rotation_started_at")?
                    .ok_or_else(malformed)?
                    .parse::<u64>()
                    .map_err(|_| malformed())?;
                if now.saturating_sub(started) < 60 {
                    return Ok(false);
                }
                let current = self.kv_read(&path).await?.ok_or_else(malformed)?;
                if field(&current, "rotation_request")?.as_deref() != Some(request_id.as_str())
                    || field(&current, "rotation_phase")?.as_deref() != Some("preparing")
                {
                    return Ok(false);
                }
                for wrapper in self.machine_handles(&vm.id).await?.pending_wrappers {
                    self.revoke_wrapping_token(&wrapper).await?;
                }
                let current = self.kv_read(&path).await?.ok_or_else(malformed)?;
                if field(&current, "rotation_request")?.as_deref() != Some(request_id.as_str())
                    || field(&current, "rotation_phase")?.as_deref() != Some("preparing")
                {
                    return Ok(false);
                }
                self.kv_patch(
                    &path,
                    current.version,
                    &BTreeMap::from([
                        ("rotation_request".into(), SecretValue::new(Vec::new())),
                        ("rotation_phase".into(), SecretValue::new(b"idle".to_vec())),
                        ("rotation_ack".into(), SecretValue::new(Vec::new())),
                        (
                            "rotation_wrapper_token".into(),
                            SecretValue::new(Vec::new()),
                        ),
                        (
                            "rotation_wrapping_accessor".into(),
                            SecretValue::new(Vec::new()),
                        ),
                        (
                            "rotation_creation_path".into(),
                            SecretValue::new(Vec::new()),
                        ),
                    ]),
                )
                .await?;
                return Ok(false);
            }
            if phase == "pending" && !acknowledged {
                let started = field(&state, "rotation_started_at")?
                    .ok_or_else(malformed)?
                    .parse::<u64>()
                    .map_err(|_| malformed())?;
                if now.saturating_sub(started) < 660 {
                    return Ok(false);
                }
                let current = self.kv_read(&path).await?.ok_or_else(malformed)?;
                if field(&current, "rotation_request")?.as_deref() != Some(request_id.as_str())
                    || field(&current, "rotation_phase")?.as_deref() != Some("pending")
                    || field(&current, "rotation_secret_id_accessor")?
                        .is_some_and(|value| !value.is_empty())
                {
                    return Ok(false);
                }
                for accessor in self.machine_handles(&vm.id).await?.pending_wrappers {
                    self.revoke_wrapping_token(&accessor).await?;
                }
                let current = self.kv_read(&path).await?.ok_or_else(malformed)?;
                if field(&current, "rotation_request")?.as_deref() != Some(request_id.as_str())
                    || field(&current, "rotation_phase")?.as_deref() != Some("pending")
                {
                    return Ok(false);
                }
                self.kv_patch(
                    &path,
                    current.version,
                    &BTreeMap::from([
                        ("rotation_request".into(), SecretValue::new(Vec::new())),
                        ("rotation_phase".into(), SecretValue::new(b"idle".to_vec())),
                        ("rotation_ack".into(), SecretValue::new(Vec::new())),
                        (
                            "rotation_wrapper_token".into(),
                            SecretValue::new(Vec::new()),
                        ),
                        (
                            "rotation_wrapping_accessor".into(),
                            SecretValue::new(Vec::new()),
                        ),
                        (
                            "rotation_creation_path".into(),
                            SecretValue::new(Vec::new()),
                        ),
                    ]),
                )
                .await?;
                return Ok(false);
            }
            if phase == "staged" && !acknowledged {
                return Ok(false);
            }
            if acknowledged && phase != "complete" {
                let secret = SecretIdAccessor(
                    field(&state, "rotation_secret_id_accessor")?.ok_or_else(malformed)?,
                );
                let token =
                    TokenAccessor(field(&state, "rotation_token_accessor")?.ok_or_else(malformed)?);
                let handles = self.machine_handles(&vm.id).await?;
                if !handles.secret_ids.contains(&secret) || !handles.tokens.contains(&token) {
                    return Err(Error::Conflict(
                        "guest rotation acknowledgement lacks active new credentials".into(),
                    ));
                }
                for wrapper in handles.pending_wrappers {
                    self.revoke_wrapping_token(&wrapper).await?;
                }
                for accessor in handles
                    .secret_ids
                    .into_iter()
                    .filter(|accessor| accessor != &secret)
                {
                    self.revoke_secret_id(&vm.id, &accessor).await?;
                }
                for accessor in handles
                    .tokens
                    .into_iter()
                    .filter(|accessor| accessor != &token)
                {
                    self.revoke_token(&accessor).await?;
                }
                let current = self.kv_read(&path).await?.ok_or_else(malformed)?;
                if field(&current, "rotation_ack")?.as_deref() != Some(request_id.as_str()) {
                    return Err(Error::Conflict(
                        "machine rotation acknowledgement changed".into(),
                    ));
                }
                self.kv_patch(
                    &path,
                    current.version,
                    &BTreeMap::from([
                        (
                            "rotation_phase".into(),
                            SecretValue::new(b"complete".to_vec()),
                        ),
                        (
                            "rotation_wrapper_token".into(),
                            SecretValue::new(Vec::new()),
                        ),
                        (
                            "rotation_wrapping_accessor".into(),
                            SecretValue::new(Vec::new()),
                        ),
                    ]),
                )
                .await?;
                return Ok(true);
            }
            if phase != "complete" && phase != "idle" {
                return Err(Error::Conflict(
                    "machine credential rotation state is inconsistent".into(),
                ));
            }
        }
        let request_id = xenkeep_core::ssh::request_nonce()?;
        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid())?
            .as_secs()
            .to_string();
        let version = self
            .kv_patch(
                &path,
                state.version,
                &BTreeMap::from([
                    (
                        "rotation_request".into(),
                        SecretValue::new(request_id.as_bytes().to_vec()),
                    ),
                    (
                        "rotation_started_at".into(),
                        SecretValue::new(started_at.into_bytes()),
                    ),
                    (
                        "rotation_phase".into(),
                        SecretValue::new(b"preparing".to_vec()),
                    ),
                    ("rotation_ack".into(), SecretValue::new(Vec::new())),
                    (
                        "rotation_wrapper_token".into(),
                        SecretValue::new(Vec::new()),
                    ),
                    (
                        "rotation_secret_id_accessor".into(),
                        SecretValue::new(Vec::new()),
                    ),
                    (
                        "rotation_token_accessor".into(),
                        SecretValue::new(Vec::new()),
                    ),
                    (
                        "rotation_wrapping_accessor".into(),
                        SecretValue::new(Vec::new()),
                    ),
                    (
                        "rotation_creation_path".into(),
                        SecretValue::new(Vec::new()),
                    ),
                ]),
            )
            .await?;
        let role = machine_role(&vm_name);
        let creation_path = format!("auth/approle/role/{role}/secret-id");
        let body = json!({"metadata":json!({"request_marker":marker,"rotation_id":request_id}).to_string()});
        let bytes = self
            .raw(
                Method::POST,
                &["auth", "approle", "role", &role, "secret-id"],
                Some(body),
                None,
                true,
                None,
            )
            .await?
            .ok_or_else(malformed)?;
        let response: Value = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        let wrapping = &response["wrap_info"];
        let accessor = string(wrapping, "accessor")?;
        if wrapping["creation_path"] != creation_path {
            self.revoke_wrapping_token(&WrappingTokenAccessor(accessor))
                .await?;
            return Err(Error::Forbidden(
                "rotated wrapper creation path mismatch".into(),
            ));
        }
        let token = string(wrapping, "token")?;
        self.kv_patch(
            &path,
            version,
            &BTreeMap::from([
                (
                    "rotation_phase".into(),
                    SecretValue::new(b"pending".to_vec()),
                ),
                (
                    "rotation_wrapper_token".into(),
                    SecretValue::new(token.into_bytes()),
                ),
                (
                    "rotation_wrapping_accessor".into(),
                    SecretValue::new(accessor.into_bytes()),
                ),
                (
                    "rotation_creation_path".into(),
                    SecretValue::new(creation_path.into_bytes()),
                ),
            ]),
        )
        .await?;
        Ok(false)
    }
    async fn cancel_pending_enrollment(&self, request_marker: &str) -> Result<()> {
        let id = VmId(request_marker.into());
        let Some(ledger) = self.kv_read(&self.state_path(&id)).await? else {
            return Ok(());
        };
        if ledger
            .fields
            .get("phase")
            .is_some_and(|value| value.expose_at_transport_boundary() == b"deleted")
        {
            return Ok(());
        }
        if ledger
            .fields
            .get("bound_vm")
            .is_some_and(|value| !value.expose_at_transport_boundary().is_empty())
        {
            return Err(Error::Conflict(
                "cannot cancel an enrollment bound to a VM".into(),
            ));
        }
        self.kv_patch(
            &self.state_path(&id),
            ledger.version,
            &BTreeMap::from([("phase".into(), SecretValue::new(b"teardown".to_vec()))]),
        )
        .await?;
        self.begin_teardown(&id).await?;
        let handles = self.machine_handles(&id).await?;
        for accessor in handles.pending_wrappers {
            self.revoke_wrapping_token(&accessor).await?;
        }
        for accessor in handles.secret_ids {
            self.revoke_secret_id(&id, &accessor).await?;
        }
        for accessor in handles.tokens {
            self.revoke_token(&accessor).await?;
        }
        for serial in handles.certificates {
            self.revoke_certificate(&serial).await?;
        }
        self.complete_teardown(&id).await
    }
    async fn enroll_machine(&self, request: &EnrollmentRequest) -> Result<MachineEnrollment> {
        if enrollment_marker(&request.deployment, &request.vm_name) != request.request_marker {
            return Err(invalid());
        }
        let valid_dns_label = |label: &str| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        let mut fqdn_labels = request.fqdn.split('.');
        if !valid_dns_label(&request.vm_name)
            || request.fqdn.len() > 253
            || fqdn_labels.next() != Some(request.vm_name.as_str())
            || fqdn_labels.next().is_none()
            || !fqdn_labels.all(valid_dns_label)
            || request.alt_names.iter().any(|alt_name| {
                let mut labels = alt_name.split('.');
                alt_name == &request.fqdn
                    || alt_name.len() > 253
                    || labels.next().is_none_or(|label| !valid_dns_label(label))
                    || labels.next().is_none_or(|label| !valid_dns_label(label))
                    || !labels.all(valid_dns_label)
            })
            || request.management_cidr.prefix_len() == 0
        {
            return Err(invalid());
        }
        let enrollment_id = VmId(request.request_marker.clone());
        let role = machine_role(&request.vm_name);
        if let Some(existing) = self
            .find_machine_enrollment(&request.request_marker)
            .await?
        {
            return Ok(existing);
        }
        if let Some(prior) = self.kv_read(&self.state_path(&enrollment_id)).await?
            && prior
                .fields
                .get("phase")
                .map(|v| v.expose_at_transport_boundary())
                != Some(b"deleted".as_slice())
        {
            return Err(Error::Conflict(
                "incomplete enrollment requires explicit recovery, not new credentials".into(),
            ));
        }
        let mut policy = String::new();
        let reconciler_path = format!("{}/keycloak/clients/xenkeep-provisioner", self.prefix);
        let access_reconciler = request
            .secret_paths
            .iter()
            .any(|path| path.mount == self.mount && path.path == reconciler_path);
        for path in &request.secret_paths {
            self.kv_path(path, "data")?;
            let own_path = format!("{}/vms/{}", self.prefix, request.vm_name);
            let service_path = path
                .path
                .strip_prefix(&format!("{}/", self.prefix))
                .unwrap_or("");
            let application_secret =
                path.path == own_path || path.path.starts_with(&format!("{own_path}/"));
            let login_secret = service_path
                .strip_prefix("login/")
                .is_some_and(|name| !name.is_empty() && !name.contains('/'));
            let identity_secret = matches!(
                service_path,
                "keycloak/admin"
                    | "keycloak/db"
                    | "keycloak/clients/xenkeep-provisioner"
                    | "keycloak/clients/grafana"
                    | "grafana/admin"
                    | "xo/api"
            );
            let access_state = access_reconciler && service_path == "state/access";
            if path.mount != self.mount
                || !(application_secret || login_secret || identity_secret || access_state)
            {
                return Err(Error::Forbidden(
                    "machine secret path outside its application or exact service boundary".into(),
                ));
            }
            if access_state {
                policy.push_str(&format!(
                    "path {} {{ capabilities = [\"read\",\"create\",\"update\",\"patch\"] }}\n",
                    json!(format!("{}/data/{}", path.mount, path.path))
                ));
            } else {
                policy.push_str(&format!(
                    "path {} {{ capabilities = [\"read\"] }}\n",
                    json!(format!("{}/data/{}", path.mount, path.path))
                ));
            }
        }
        if access_reconciler {
            policy.push_str(&format!(
                "path {} {{ capabilities = [\"read\"] }}\npath {} {{ capabilities = [\"list\"] }}\npath {} {{ capabilities = [\"update\"] }}\npath {} {{ capabilities = [\"update\"] }}\npath {} {{ capabilities = [\"read\"] }}\n",
                json!("sys/auth"),
                json!("auth/token/accessors"),
                json!("auth/token/lookup-accessor"),
                json!("auth/token/revoke-accessor"),
                json!("identity/entity/id/*")
            ));
        }
        policy.push_str(&format!(
            "path {} {{ capabilities = [\"create\",\"update\"] }}\n",
            json!(format!("pki_int/sign/{role}"))
        ));
        policy.push_str(&format!(
            "path {} {{ capabilities = [\"create\",\"update\"] }}\n",
            json!(format!("pki_int/issue/{role}"))
        ));
        policy.push_str(&format!(
            "path {} {{ capabilities = [\"read\",\"create\",\"update\",\"patch\"] }}\n",
            json!(format!(
                "{}/data/{}/state/vms/{}",
                self.mount, self.prefix, request.request_marker
            ))
        ));
        self.put_policy(&role, &policy).await?;
        let mut allowed_domains = Vec::with_capacity(1 + request.alt_names.len());
        allowed_domains.push(request.fqdn.clone());
        allowed_domains.extend(request.alt_names.iter().cloned());
        self.api(Method::POST,&["pki_int","roles",&role],Some(json!({"allowed_domains":allowed_domains,"allow_bare_domains":true,"allow_subdomains":false,"allow_glob_domains":false,"allow_ip_sans":false,"max_ttl":"1h","enforce_hostnames":true}))).await?;
        let cidr = request.management_cidr.to_string();
        self.api(Method::POST,&["auth","approle","role",&role],Some(json!({"token_policies":[role],"token_type":"service","token_ttl":"20m","token_max_ttl":"1h","token_num_uses":0,"secret_id_num_uses":0,"secret_id_ttl":0,"secret_id_bound_cidrs":[cidr],"token_bound_cidrs":[cidr]}))).await?;
        let role_id = string(
            &self
                .api(
                    Method::GET,
                    &["auth", "approle", "role", &role, "role-id"],
                    None,
                )
                .await?["data"],
            "role_id",
        )?;
        self.patch_ledger(
            &enrollment_id,
            BTreeMap::from([
                (
                    "fqdn".into(),
                    SecretValue::new(request.fqdn.as_bytes().to_vec()),
                ),
                (
                    "vm_name".into(),
                    SecretValue::new(request.vm_name.as_bytes().to_vec()),
                ),
                ("phase".into(), SecretValue::new(b"active".to_vec())),
                (
                    "marker".into(),
                    SecretValue::new(request.request_marker.as_bytes().to_vec()),
                ),
                (
                    "role_id".into(),
                    SecretValue::new(role_id.as_bytes().to_vec()),
                ),
            ]),
        )
        .await?;
        self.patch_ledger(
            &enrollment_id,
            BTreeMap::from([
                ("bound_vm".into(), SecretValue::new(Vec::new())),
                (
                    "clone_attempted".into(),
                    SecretValue::new(b"false".to_vec()),
                ),
                (
                    "application_paths".into(),
                    SecretValue::new(
                        serde_json::to_vec(
                            &request
                                .secret_paths
                                .iter()
                                .map(|p| &p.path)
                                .collect::<Vec<_>>(),
                        )
                        .map_err(|_| invalid())?,
                    ),
                ),
            ]),
        )
        .await?;
        let guest_path = SecretPath {
            mount: self.mount.clone(),
            path: format!("{}/state/vms/{}", self.prefix, request.request_marker),
        };
        let version = self.kv_read(&guest_path).await?.map_or(0, |v| v.version);
        self.kv_patch(
            &guest_path,
            version,
            &BTreeMap::from([
                ("phase".into(), SecretValue::new(b"active".to_vec())),
                (
                    "vm_name".into(),
                    SecretValue::new(request.vm_name.as_bytes().to_vec()),
                ),
            ]),
        )
        .await?;
        let bytes = self.raw(Method::POST,&["auth","approle","role",&role,"secret-id"],Some(json!({"metadata":json!({"request_marker":request.request_marker}).to_string()})),None,true,None).await?.ok_or_else(malformed)?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        let token = string(&value["wrap_info"], "token")?;
        let creation_path = format!("auth/approle/role/{role}/secret-id");
        if value["wrap_info"]["creation_path"] != creation_path {
            return Err(malformed());
        }
        let accessor = string(&value["wrap_info"], "accessor")?;
        self.patch_ledger(
            &enrollment_id,
            BTreeMap::from([
                (
                    "pending_wrapper".into(),
                    SecretValue::new(token.as_bytes().to_vec()),
                ),
                (
                    "wrapping_accessor".into(),
                    SecretValue::new(accessor.as_bytes().to_vec()),
                ),
            ]),
        )
        .await?;
        Ok(MachineEnrollment {
            request_marker: request.request_marker.clone(),
            role_id,
            wrapping_token: SecretValue::new(token.into_bytes()),
            wrapping_accessor: WrappingTokenAccessor(accessor),
            wrapping_creation_path: creation_path,
            expires_in: Duration::from_secs(600),
        })
    }
    async fn begin_teardown(&self, vm: &VmId) -> Result<()> {
        let ledger = self.ledger(vm).await?;
        let marker = text(ledger.fields.get("marker").ok_or_else(malformed)?)?;
        if ledger
            .fields
            .get("phase")
            .is_some_and(|v| v.expose_at_transport_boundary() == b"deleted")
        {
            return Ok(());
        }
        self.patch_ledger(
            &VmId(marker.into()),
            BTreeMap::from([("phase".into(), SecretValue::new(b"teardown".to_vec()))]),
        )
        .await?;
        self.patch_ledger(
            vm,
            BTreeMap::from([("phase".into(), SecretValue::new(b"teardown".to_vec()))]),
        )
        .await?;
        let guest_path = SecretPath {
            mount: self.mount.clone(),
            path: format!("{}/state/vms/{}", self.prefix, marker),
        };
        let version = self.kv_read(&guest_path).await?.map_or(0, |v| v.version);
        self.kv_patch(
            &guest_path,
            version,
            &BTreeMap::from([("phase".into(), SecretValue::new(b"teardown".to_vec()))]),
        )
        .await?;
        let vm_name = text(ledger.fields.get("vm_name").ok_or_else(malformed)?)?;
        let role = machine_role(vm_name);
        self.api(Method::DELETE, &["pki_int", "roles", &role], None)
            .await
            .or_else(ignore_missing)?;
        for wrapper in self.machine_handles(vm).await?.pending_wrappers {
            self.revoke_wrapping_token(&wrapper).await?;
        }
        // Destroy every currently issued SecretID, then remove the role to deny new logins.
        for accessor in self.list_role_secret_ids(&role).await? {
            self.revoke_secret_id(vm, &SecretIdAccessor(accessor))
                .await?;
        }
        self.api(Method::DELETE, &["auth", "approle", "role", &role], None)
            .await
            .or_else(ignore_missing)?;
        Ok(())
    }
    async fn machine_handles(&self, vm: &VmId) -> Result<RevocationHandles> {
        let ledger = self.ledger(vm).await?;
        let vm_name = text(ledger.fields.get("vm_name").ok_or_else(malformed)?)?;
        let role = machine_role(vm_name);
        let mut secret_ids = Vec::new();
        let ids = self.list_role_secret_ids(&role).await?;
        for id in ids {
            secret_ids.push(SecretIdAccessor(id));
        }
        let mut tokens = Vec::new();
        let mut pending_wrappers = Vec::new();
        for accessor in self.list(&["auth", "token", "accessors"]).await? {
            let value = self
                .api(
                    Method::POST,
                    &["auth", "token", "lookup-accessor"],
                    Some(json!({"accessor":accessor})),
                )
                .await?;
            if value["data"]["path"] == format!("auth/approle/role/{role}/secret-id")
                || ledger
                    .fields
                    .get("wrapping_accessor")
                    .is_some_and(|v| v.expose_at_transport_boundary() == accessor.as_bytes())
            {
                pending_wrappers.push(WrappingTokenAccessor(accessor.clone()));
            }
            if value["data"]["meta"]["vm_id"] == vm.0
                || value["data"]["path"] == "auth/approle/login"
                    && value["data"]["meta"]["role_name"] == role
            {
                tokens.push(TokenAccessor(accessor));
            }
        }
        let fqdn = text(ledger.fields.get("fqdn").ok_or_else(malformed)?)?;
        let mut certificates = Vec::new();
        for serial in self.list(&["pki_int", "certs"]).await? {
            let value = self
                .api(Method::GET, &["pki_int", "cert", &serial], None)
                .await?;
            if value["data"]["revocation_time"].as_u64().unwrap_or(0) != 0 {
                continue;
            }
            let certificate = string(&value["data"], "certificate")?;
            let (_, pem) = x509_parser::pem::parse_x509_pem(certificate.as_bytes())
                .map_err(|_| malformed())?;
            let cert = pem.parse_x509().map_err(|_| malformed())?;
            if cert
                .subject()
                .iter_common_name()
                .any(|cn| cn.as_str().is_ok_and(|name| name == fqdn))
            {
                certificates.push(CertificateSerial(serial));
            }
        }
        Ok(RevocationHandles {
            vm_id: vm.clone(),
            pending_wrappers,
            secret_ids,
            tokens,
            certificates,
        })
    }
    async fn revoke_secret_id(&self, vm: &VmId, accessor: &SecretIdAccessor) -> Result<()> {
        let ledger = self.ledger(vm).await?;
        let vm_name = text(ledger.fields.get("vm_name").ok_or_else(malformed)?)?;
        let role = machine_role(vm_name);
        self.api(
            Method::POST,
            &[
                "auth",
                "approle",
                "role",
                &role,
                "secret-id-accessor",
                "destroy",
            ],
            Some(json!({"secret_id_accessor":accessor.0})),
        )
        .await?;
        Ok(())
    }
    async fn revoke_wrapping_token(&self, accessor: &WrappingTokenAccessor) -> Result<()> {
        self.api(
            Method::POST,
            &["auth", "token", "revoke-accessor"],
            Some(json!({"accessor":accessor.0})),
        )
        .await?;
        Ok(())
    }
    async fn complete_teardown(&self, vm: &VmId) -> Result<()> {
        let handles = self.machine_handles(vm).await?;
        if !handles.pending_wrappers.is_empty()
            || !handles.tokens.is_empty()
            || !handles.secret_ids.is_empty()
            || !handles.certificates.is_empty()
        {
            return Err(Error::Conflict("machine credentials remain active".into()));
        }
        let ledger = self.ledger(vm).await?;
        let marker = text(ledger.fields.get("marker").ok_or_else(malformed)?)?;
        for id in [vm.clone(), VmId(marker.into())] {
            self.patch_ledger(
                &id,
                BTreeMap::from([("phase".into(), SecretValue::new(b"deleted".to_vec()))]),
            )
            .await?;
        }
        Ok(())
    }
    async fn revoke_token(&self, accessor: &TokenAccessor) -> Result<()> {
        self.api(
            Method::POST,
            &["auth", "token", "revoke-accessor"],
            Some(json!({"accessor":accessor.0})),
        )
        .await?;
        Ok(())
    }
    async fn revoke_certificate(&self, serial: &CertificateSerial) -> Result<()> {
        self.api(
            Method::POST,
            &["pki_int", "revoke"],
            Some(json!({"serial_number":serial.0})),
        )
        .await?;
        Ok(())
    }
    async fn sign_certificate(&self, request: &CertificateRequest) -> Result<IssuedCertificate> {
        let ledger = self.ledger(&request.vm_id).await?;
        if ledger
            .fields
            .get("phase")
            .is_some_and(|s| s.expose_at_transport_boundary() == b"teardown")
            || ledger
                .fields
                .get("fqdn")
                .map(|s| s.expose_at_transport_boundary())
                != Some(request.fqdn.as_bytes())
        {
            return Err(Error::Forbidden(
                "machine certificate identity mismatch or teardown".into(),
            ));
        }
        let vm_name = text(ledger.fields.get("vm_name").ok_or_else(malformed)?)?;
        let role = machine_role(vm_name);
        let value = self
            .api(
                Method::POST,
                &["pki_int", "sign", &role],
                Some(json!({
                    "csr": request.csr_pem,
                    "common_name": request.fqdn,
                    "ttl": format!("{}s", request.ttl.as_secs())
                })),
            )
            .await?;
        let data = &value["data"];
        let serial = string(data, "serial_number")?;
        self.patch_ledger(
            &request.vm_id,
            BTreeMap::from([(
                format!("certificate:{serial}"),
                SecretValue::new(b"issued".to_vec()),
            )]),
        )
        .await?;
        Ok(IssuedCertificate {
            serial: CertificateSerial(serial),
            certificate_pem: string(data, "certificate")?,
            ca_chain_pem: data["ca_chain"]
                .as_array()
                .ok_or_else(malformed)?
                .iter()
                .map(|v| v.as_str().map(str::to_owned).ok_or_else(malformed))
                .collect::<Result<_>>()?,
        })
    }
    async fn sign_ssh(&self, request: &SshSigningRequest) -> Result<String> {
        if request.ttl.is_zero() || request.ttl > Duration::from_secs(8 * 3600) {
            return Err(invalid());
        }
        let value = self.api(Method::POST,&["ssh-client-signer","sign",&request.role],Some(json!({"public_key":request.public_key,"valid_principals":request.principals.join(","),"cert_type":"user","ttl":format!("{}s",request.ttl.as_secs())}))).await?;
        string(&value["data"], "signed_key")
    }
    async fn configure_oidc(&self, config: &HumanOidcConfig) -> Result<()> {
        let issuer = Url::parse(&config.issuer).map_err(|_| invalid())?;
        if issuer.scheme() != "https"
            || !issuer.username().is_empty()
            || issuer.password().is_some()
            || issuer.query().is_some()
            || issuer.fragment().is_some()
            || config.groups.len() != 3
            || config.groups.iter().any(|(group, policy)| {
                !xenkeep_core::access::GROUP_POLICIES.contains(&(group.as_str(), policy.as_str()))
            })
        {
            return Err(invalid());
        }
        let auth = self.api(Method::GET, &["sys", "auth"], None).await?;
        if let Some(existing) = auth["data"].get("oidc/") {
            if existing["type"] != "oidc" {
                return Err(Error::Conflict(
                    "incompatible existing OIDC auth mount".into(),
                ));
            }
        } else {
            self.api(
                Method::POST,
                &["sys", "auth", "oidc"],
                Some(json!({"type":"oidc"})),
            )
            .await?;
        }
        self.api(
            Method::POST,
            &["sys", "auth", "oidc", "tune"],
            Some(json!({"default_lease_ttl":"5m","max_lease_ttl":"5m"})),
        )
        .await?;
        self.api(Method::POST, &["auth", "oidc", "config"], Some(json!({"oidc_discovery_url":config.issuer,"oidc_client_id":"openbao","oidc_client_secret":text(&config.client_secret)?,"oidc_discovery_ca_pem":config.ca_pem,"default_role":"infrastructure"}))).await?;
        self.api(Method::POST, &["auth", "oidc", "role", "infrastructure"], Some(json!({
            "role_type":"oidc","user_claim":"sub","groups_claim":"groups","oidc_scopes":["profile","email","groups"],
            "allowed_redirect_uris":config.redirect_uris,"bound_audiences":["openbao"],
            "bound_claims":{"groups":config.groups.iter().map(|(g,_)|g).collect::<Vec<_>>()},
            "token_policies":[],"token_no_default_policy":true,"token_type":"service",
            "token_ttl":300,"token_max_ttl":300,"token_explicit_max_ttl":300
        }))).await?;
        let auth = self.api(Method::GET, &["sys", "auth"], None).await?;
        let accessor = string(&auth["data"]["oidc/"], "accessor")?;
        for (name, policy) in &config.groups {
            let existing = self
                .raw(
                    Method::GET,
                    &["identity", "group", "name", name],
                    None,
                    None,
                    false,
                    None,
                )
                .await?;
            let existing = existing
                .map(|bytes| serde_json::from_slice::<Value>(&bytes).map_err(|_| malformed()))
                .transpose()?;
            let id = if let Some(group) = &existing {
                if group["data"]["type"] != "external" {
                    return Err(Error::Conflict(
                        "OIDC policy group collides with internal group".into(),
                    ));
                }
                let id = string(&group["data"], "id")?;
                self.api(
                    Method::POST,
                    &["identity", "group", "id", &id],
                    Some(json!({"policies":[policy]})),
                )
                .await?;
                id
            } else {
                let group = self
                    .api(
                        Method::POST,
                        &["identity", "group"],
                        Some(json!({"name":name,"type":"external","policies":[policy]})),
                    )
                    .await?;
                string(&group["data"], "id")?
            };
            if let Some(group) = &existing
                && !group["data"]["alias"].is_null()
                && group["data"]["alias"]
                    .as_object()
                    .is_some_and(|map| !map.is_empty())
            {
                let alias = &group["data"]["alias"];
                if alias["name"] != *name
                    || alias["mount_accessor"] != accessor
                    || alias["canonical_id"] != id
                {
                    return Err(Error::Conflict(
                        "OIDC external group alias differs; refusing ownership takeover".into(),
                    ));
                }
            } else {
                self.api(
                    Method::POST,
                    &["identity", "group-alias"],
                    Some(json!({"name":name,"mount_accessor":accessor,"canonical_id":id})),
                )
                .await?;
            }
        }
        for (role, principals) in [("operator", "ops"), ("admin", "admin,root")] {
            self.api(Method::POST, &["ssh-client-signer", "roles", role], Some(json!({"key_type":"ca","allow_user_certificates":true,"allowed_users":principals,"default_user":principals.split(',').next(),"ttl":"8h","max_ttl":"8h","allowed_extensions":"permit-pty"}))).await?;
        }
        Ok(())
    }
    async fn human_tokens(&self) -> Result<Vec<HumanToken>> {
        let auth = self.api(Method::GET, &["sys", "auth"], None).await?;
        let Some(mount) = auth["data"].get("oidc/") else {
            return Ok(Vec::new());
        };
        if mount["type"] != "oidc" {
            return Err(Error::Conflict("incompatible OIDC auth mount".into()));
        }
        let oidc_accessor = string(mount, "accessor")?;
        let mut tokens = Vec::new();
        for accessor in self.list(&["auth", "token", "accessors"]).await? {
            let token = match self
                .api(
                    Method::POST,
                    &["auth", "token", "lookup-accessor"],
                    Some(json!({"accessor":accessor})),
                )
                .await
            {
                Ok(value) => value,
                Err(error) => return Err(error),
            };
            let data = &token["data"];
            if !data["path"]
                .as_str()
                .is_some_and(|path| path.starts_with("auth/oidc/"))
            {
                continue;
            }
            let entity_id = string(data, "entity_id")?;
            let entity = self
                .api(Method::GET, &["identity", "entity", "id", &entity_id], None)
                .await?;
            let aliases = entity["data"]["aliases"].as_array().ok_or_else(malformed)?;
            let matching: Vec<_> = aliases
                .iter()
                .filter(|alias| alias["mount_accessor"] == oidc_accessor)
                .collect();
            let [alias] = matching.as_slice() else {
                return Err(Error::Conflict(
                    "OIDC token has no unique subject alias; refusing to hide orphaned access"
                        .into(),
                ));
            };
            tokens.push(HumanToken {
                accessor: TokenAccessor(accessor),
                subject_id: string(alias, "name")?,
            });
        }
        Ok(tokens)
    }
    async fn snapshot(&self) -> Result<SecretValue> {
        Ok(SecretValue::new(
            self.raw(
                Method::GET,
                &["sys", "storage", "raft", "snapshot"],
                None,
                None,
                false,
                None,
            )
            .await?
            .ok_or_else(malformed)?,
        ))
    }
    async fn restore_snapshot(&self, snapshot: &SecretValue) -> Result<()> {
        self.raw(
            Method::POST,
            &["sys", "storage", "raft", "snapshot"],
            None,
            None,
            false,
            Some(snapshot.expose_at_transport_boundary()),
        )
        .await?
        .ok_or_else(malformed)?;
        Ok(())
    }
    async fn purge_application_secrets(&self, vm: &VmId) -> Result<()> {
        let ledger = self.ledger(vm).await?;
        if ledger
            .fields
            .get("phase")
            .map(|s| s.expose_at_transport_boundary())
            != Some(b"deleted".as_slice())
        {
            return Err(Error::Conflict(
                "application purge requires verified completed teardown".into(),
            ));
        }
        let paths: Vec<String> = serde_json::from_slice(
            ledger
                .fields
                .get("application_paths")
                .ok_or_else(malformed)?
                .expose_at_transport_boundary(),
        )
        .map_err(|_| malformed())?;
        let name = text(ledger.fields.get("vm_name").ok_or_else(malformed)?)?;
        let own_prefix = format!("{}/vms/{name}", self.prefix);
        if paths
            .iter()
            .any(|path| !(path == &own_prefix || path.starts_with(&format!("{own_prefix}/"))))
        {
            return Err(Error::Forbidden(
                "purge refused for shared or foreign application paths".into(),
            ));
        }
        let marker = text(ledger.fields.get("marker").ok_or_else(malformed)?)?;
        let index = SecretPath {
            mount: self.mount.clone(),
            path: format!("{}/state/enrollments", self.prefix),
        };
        for key in self.list(&self.kv_path(&index, "metadata")?).await? {
            let other = self.ledger(&VmId(key)).await?;
            if other
                .fields
                .get("marker")
                .map(|v| v.expose_at_transport_boundary())
                == Some(marker.as_bytes())
                || other
                    .fields
                    .get("phase")
                    .is_some_and(|v| v.expose_at_transport_boundary() == b"deleted")
            {
                continue;
            }
            let selected: Vec<String> = serde_json::from_slice(
                other
                    .fields
                    .get("application_paths")
                    .ok_or_else(malformed)?
                    .expose_at_transport_boundary(),
            )
            .map_err(|_| malformed())?;
            if selected.iter().any(|path| paths.contains(path)) {
                return Err(Error::Conflict(
                    "application secret history remains shared by another enrollment".into(),
                ));
            }
        }
        for path in paths {
            self.api(
                Method::DELETE,
                &self.kv_path(
                    &SecretPath {
                        mount: self.mount.clone(),
                        path,
                    },
                    "metadata",
                )?,
                None,
            )
            .await
            .or_else(ignore_missing)?;
        }
        Ok(())
    }
}
fn ignore_missing(error: Error) -> Result<Value> {
    match error {
        Error::Conflict(message) if message == "secrets resource missing" => Ok(Value::Null),
        other => Err(other),
    }
}
fn parse_seal(value: &Value) -> Result<SealStatus> {
    Ok(SealStatus {
        initialized: value["initialized"].as_bool().ok_or_else(malformed)?,
        sealed: value["sealed"].as_bool().ok_or_else(malformed)?,
        threshold: value["t"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(malformed)?,
        progress: value["progress"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(malformed)?,
    })
}
impl VaultClient {
    async fn list(&self, path: &[&str]) -> Result<Vec<String>> {
        self.list_with_optional_bad_request(path, None).await
    }
    async fn list_role_secret_ids(&self, role: &str) -> Result<Vec<String>> {
        let missing_role = format!("role \"{role}\" does not exist");
        let expected_error = [missing_role.as_str()];
        self.list_with_optional_bad_request(
            &["auth", "approle", "role", role, "secret-id"],
            Some(&expected_error),
        )
        .await
    }
    async fn list_with_optional_bad_request(
        &self,
        path: &[&str],
        expected_bad_request: Option<&[&str]>,
    ) -> Result<Vec<String>> {
        let method = Method::from_bytes(b"LIST").map_err(|_| invalid())?;
        let response = if let Some(expected) = expected_bad_request {
            self.raw_optional_bad_request(method, path, expected)
                .await?
        } else {
            self.raw(method, path, None, None, false, None).await?
        };
        let Some(bytes) = response else {
            return Ok(Vec::new());
        };
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        let keys = value["data"]["keys"].as_array().ok_or_else(malformed)?;
        if keys.len() > 10_000 {
            return Err(Error::UnsupportedCapability(
                "accessor enumeration exceeds bounded request scope".into(),
            ));
        }
        keys.iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or_else(malformed))
            .collect()
    }
}
fn same_machine_identity(a: &ManagedVm, b: &ManagedVm) -> bool {
    a.id == b.id && a.name == b.name && a.ownership == b.ownership && a.resources == b.resources
}

impl VaultClient {
    /// Inspect the server-generated authorization request, without redeeming a code or accepting a JWT.
    pub async fn oidc_pkce_ready(&self) -> Result<()> {
        let nonce = xenkeep_core::ssh::request_nonce()?;
        let response = self.api(Method::POST, &["auth", "oidc", "oidc", "auth_url"], Some(json!({"role":"infrastructure","redirect_uri":"http://localhost:8250/oidc/callback","client_nonce":nonce}))).await?;
        let url = Url::parse(&string(&response["data"], "auth_url")?).map_err(|_| malformed())?;
        let parameters: BTreeMap<_, _> = url.query_pairs().collect();
        if url.scheme() != "https"
            || parameters.get("response_type").map(|s| s.as_ref()) != Some("code")
            || parameters.get("code_challenge_method").map(|s| s.as_ref()) != Some("S256")
            || ["state", "nonce", "code_challenge"]
                .iter()
                .any(|key| parameters.get(*key).is_none_or(|value| value.is_empty()))
        {
            return Err(Error::UnsupportedCapability("OIDC server must demonstrate authorization code, state, nonce and S256 PKCE before SSH login".into()));
        }
        Ok(())
    }
}
