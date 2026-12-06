use std::{net::IpAddr, path::Path, time::Duration};

use reqwest::{
    StatusCode, Url,
    header::{COOKIE, HeaderValue},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    sync::OnceCell,
    time::{Instant, sleep, timeout},
};
use xenkeep_core::{
    backend::{VmBackend, VmInventoryEntry},
    *,
};

const MAX_RESPONSE: usize = 8 * 1024 * 1024;
const TASK_DEADLINE: Duration = Duration::from_secs(600);

/// Credentials are only attached to this origin; redirects are never followed.
/// Runtime Swagger is retained for the lifetime of this authenticated client.
pub struct Client {
    http: reqwest::Client,
    origin: Url,
    cookie: HeaderValue,
    deadline: Duration,
    schema: OnceCell<Schema>,
}

struct Schema {
    document: Value,
    digest: String,
}

impl Client {
    /// Accept an HTTPS origin (or normalize WSS to HTTPS), never URL credentials.
    /// A CA bundle augments the platform/public roots, without disabling verification.
    pub fn new(
        base_url: &str,
        token: SecretValue,
        deadline: Duration,
        ca_bundle: Option<&Path>,
    ) -> Result<Self> {
        let mut origin =
            Url::parse(base_url).map_err(|_| Error::InvalidConfig("invalid XO origin".into()))?;
        if origin.scheme() == "wss" {
            origin
                .set_scheme("https")
                .map_err(|_| Error::InvalidConfig("invalid XO scheme".into()))?;
        }
        if origin.scheme() != "https"
            || origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !matches!(origin.path(), "" | "/")
            || deadline.is_zero()
        {
            return Err(Error::InvalidConfig("XO requires an HTTPS origin without credentials, path, query or fragment and a positive deadline".into()));
        }
        origin.set_path("/");
        let token = token.expose_at_transport_boundary();
        // RFC 6265 cookie-octet: reject separators so a credential cannot add a second cookie.
        if token.is_empty()
            || !token
                .iter()
                .all(|b| matches!(*b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e))
        {
            return Err(Error::InvalidConfig(
                "XO token is not a single cookie value".into(),
            ));
        }
        let mut encoded = b"authenticationToken=".to_vec();
        encoded.extend_from_slice(token);
        let mut cookie = HeaderValue::from_bytes(&encoded)
            .map_err(|_| Error::InvalidConfig("invalid XO cookie".into()))?;
        cookie.set_sensitive(true);
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .connect_timeout(deadline)
            .timeout(deadline);
        if let Some(path) = ca_bundle {
            let pem = std::fs::read(path)
                .map_err(|_| Error::InvalidConfig("cannot read XO CA bundle".into()))?;
            let certificates = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|_| Error::InvalidConfig("invalid XO CA bundle".into()))?;
            if certificates.is_empty() {
                return Err(Error::InvalidConfig("empty XO CA bundle".into()));
            }
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
        }
        Ok(Self {
            http: builder.build().map_err(|_| {
                Error::Transport("cannot construct verified XO HTTPS client".into())
            })?,
            origin,
            cookie,
            deadline,
            schema: OnceCell::new(),
        })
    }

    async fn get_bytes(&self, path: &str) -> Result<Vec<u8>> {
        // Server-provided collection links are constrained before reaching this boundary.
        if !path.starts_with("/rest/v0/")
            || path.contains(['?', '#', '\\'])
            || path.split('/').any(|s| matches!(s, "." | ".."))
        {
            return Err(Error::Transport("invalid XO REST resource path".into()));
        }
        let mut url = self.origin.clone();
        url.set_path(path);
        let mut response = self
            .http
            .get(url)
            .header(COOKIE, self.cookie.clone())
            .send()
            .await
            .map_err(transport)?;
        match response.status() {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(Error::Forbidden(
                    "XO authentication or authorization denied".into(),
                ));
            }
            StatusCode::NOT_FOUND => {
                return Err(Error::Conflict("XO resource no longer exists".into()));
            }
            status if status.is_redirection() => {
                return Err(Error::Forbidden(
                    "XO redirect refused; configure its canonical HTTPS origin".into(),
                ));
            }
            status if !status.is_success() => {
                return Err(Error::Transport(format!(
                    "XO HTTP status {}",
                    status.as_u16()
                )));
            }
            _ => {}
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport)? {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE {
                return Err(Error::Transport("XO response exceeds size limit".into()));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn send_response(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, Option<Value>)> {
        if !path.starts_with("/rest/v0/")
            || path.contains(['?', '#', '\\'])
            || path.split('/').any(|segment| matches!(segment, "." | ".."))
        {
            return Err(Error::Transport("invalid XO REST resource path".into()));
        }
        let write = method != reqwest::Method::GET;
        let mut url = self.origin.clone();
        url.set_path(path);
        let mut request = self
            .http
            .request(method, url)
            .header(COOKIE, self.cookie.clone());
        if let Some(body) = body {
            request = request.json(body);
        }
        let mut response = request.send().await.map_err(|_| {
            Error::AmbiguousOutcome("XO request outcome unknown; reconcile before retry".into())
        })?;
        let status = response.status();
        if !status.is_success() {
            return Ok((status, None));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| {
            Error::AmbiguousOutcome("XO response outcome unknown; reconcile before retry".into())
        })? {
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE {
                return Err(if write {
                    Error::AmbiguousOutcome(
                        "XO response exceeds size limit; reconcile before retry".into(),
                    )
                } else {
                    Error::Transport("XO response exceeds size limit".into())
                });
            }
            bytes.extend_from_slice(&chunk);
        }
        let value = if bytes.is_empty() {
            None
        } else {
            Some(serde_json::from_slice(&bytes).map_err(|_| {
                if write {
                    Error::AmbiguousOutcome("XO response unreadable; reconcile before retry".into())
                } else {
                    Error::Transport("invalid XO JSON response".into())
                }
            })?)
        };
        Ok((status, value))
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, Option<Value>)> {
        let (status, value) = self.send_response(method, path, body).await?;
        if status.is_success() {
            return Ok((status, value));
        }
        Err(match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                Error::Forbidden("XO authentication or authorization denied".into())
            }
            StatusCode::NOT_FOUND => Error::Conflict("XO resource no longer exists".into()),
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
                Error::InvalidConfig("XO rejected request".into())
            }
            StatusCode::CONFLICT => Error::Conflict("XO resource conflicts with request".into()),
            status if status.is_server_error() => Error::AmbiguousOutcome(
                "XO write returned server failure; reconcile before retry".into(),
            ),
            status if status.is_redirection() => {
                Error::Forbidden("XO redirect refused; configure its canonical HTTPS origin".into())
            }
            status => Error::Transport(format!("XO HTTP status {}", status.as_u16())),
        })
    }

    async fn get_optional(&self, path: &str) -> Result<Option<Value>> {
        let (status, value) = self.send_response(reqwest::Method::GET, path, None).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(match status {
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    Error::Forbidden("XO authentication or authorization denied".into())
                }
                StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
                    Error::InvalidConfig("XO rejected request".into())
                }
                StatusCode::CONFLICT => {
                    Error::Conflict("XO resource conflicts with request".into())
                }
                status if status.is_server_error() => Error::AmbiguousOutcome(
                    "XO read returned server failure; reconcile before retry".into(),
                ),
                status if status.is_redirection() => Error::Forbidden(
                    "XO redirect refused; configure its canonical HTTPS origin".into(),
                ),
                status => Error::Transport(format!("XO HTTP status {}", status.as_u16())),
            });
        }
        value
            .map(Some)
            .ok_or_else(|| Error::Transport("empty XO JSON response".into()))
    }

    async fn task_id(&self, path: &str, body: Option<&Value>) -> Result<String> {
        let (status, value) = self.send(reqwest::Method::POST, path, body).await?;
        if status != StatusCode::ACCEPTED {
            return Err(Error::AmbiguousOutcome(
                "XO action did not return an accepted task; reconcile before retry".into(),
            ));
        }
        value
            .and_then(|value| {
                value
                    .get("taskId")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .filter(|id| valid_id(id))
            .ok_or_else(|| {
                Error::AmbiguousOutcome("XO task ID unreadable; reconcile before retry".into())
            })
    }

    async fn vm_disks(&self, vm_id: &str) -> Result<Vec<Value>> {
        let response = self.get(&format!("/rest/v0/vms/{vm_id}/vdis")).await?;
        let links = response
            .as_array()
            .ok_or_else(|| Error::Transport("XO VM disk list is not an array".into()))?;
        let mut disks = Vec::with_capacity(links.len());
        for link in links {
            let href = link
                .as_str()
                .or_else(|| link.get("href").and_then(Value::as_str))
                .ok_or_else(|| Error::Transport("XO disk link is unreadable".into()))?;
            let id = href.strip_prefix("/rest/v0/vdis/").unwrap_or(href);
            if !valid_id(id) {
                return Err(Error::Forbidden(
                    "XO disk link is outside its collection".into(),
                ));
            }
            let disk = self.get(&format!("/rest/v0/vdis/{id}")).await?;
            if disk["id"].as_str() != Some(id) {
                return Err(Error::Conflict(
                    "XO disk identity disagrees with its link".into(),
                ));
            }
            disks.push(disk);
        }
        Ok(disks)
    }

    async fn managed_vm(&self, vm: &Value) -> Result<Option<ManagedVm>> {
        let description = vm["name_description"].as_str().unwrap_or_default();
        if !description.starts_with("xenkeep:") {
            if vm["tags"]
                .as_array()
                .is_some_and(|tags| tags.iter().any(|tag| tag == "xenkeep"))
            {
                return Err(Error::Conflict(
                    "VM tagged xenkeep lacks a valid ownership marker".into(),
                ));
            }
            return Ok(None);
        }
        let parts: Vec<_> = description.split(':').collect();
        if parts.len() != 4
            || parts[0] != "xenkeep"
            || parts[1] != "v1"
            || parts[2].len() != 64
            || !parts[2]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || parts[3].is_empty()
            || parts[3].len() > 128
            || !parts[3]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(Error::Conflict("malformed xenkeep ownership marker".into()));
        }
        let id = object_id(vm)?;
        let disks = self.vm_disks(&id).await?;
        let disk_bytes = disks
            .iter()
            .map(|disk| {
                disk["size"]
                    .as_u64()
                    .ok_or_else(|| Error::Transport("XO disk size is unreadable".into()))
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .max()
            .ok_or_else(|| Error::Transport("XO managed VM has no disks".into()))?;
        let vcpus = u32::try_from(
            vm.pointer("/CPUs/number")
                .and_then(Value::as_u64)
                .ok_or_else(|| Error::Transport("XO VM CPU count is unreadable".into()))?,
        )
        .map_err(|_| Error::Transport("XO VM CPU count is out of range".into()))?;
        let memory_bytes = vm
            .pointer("/memory/size")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::Transport("XO VM memory size is unreadable".into()))?;
        let name = vm["name_label"]
            .as_str()
            .ok_or_else(|| Error::Transport("XO VM name is unreadable".into()))?;
        Ok(Some(ManagedVm {
            id: VmId(id),
            name: name.into(),
            ownership: Ownership {
                deployment: DeploymentId(parts[2].into()),
                request_marker: parts[3].into(),
            },
            resources: VmResources {
                vcpus,
                memory_bytes,
                disk_bytes,
            },
            power_state: match vm["power_state"].as_str() {
                Some("Running") => VmPowerState::Running,
                Some("Halted") => VmPowerState::Stopped,
                _ => VmPowerState::Unknown,
            },
        }))
    }

    async fn tag_managed_vm(&self, id: &str) -> Result<()> {
        self.send(
            reqwest::Method::PUT,
            &format!("/rest/v0/vms/{id}/tags/xenkeep"),
            None,
        )
        .await?;
        Ok(())
    }

    async fn get(&self, path: &str) -> Result<Value> {
        let body = self.get_bytes(path).await?;
        serde_json::from_slice(&body)
            .map_err(|_| Error::Transport("invalid XO JSON response".into()))
    }

    async fn schema(&self) -> Result<&Schema> {
        self.schema
            .get_or_try_init(|| async {
                let bytes = self.get_bytes("/rest/v0/docs/swagger.json").await?;
                let document: Value = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::Transport("invalid XO Swagger JSON".into()))?;
                if !document["paths"].is_object()
                    || !(document["openapi"].is_string() || document["swagger"].is_string())
                {
                    return Err(Error::UnsupportedCapability(
                        "XO document is not an OpenAPI/Swagger contract".into(),
                    ));
                }
                Ok(Schema {
                    document,
                    digest: format!("{:x}", Sha256::digest(&bytes)),
                })
            })
            .await
    }

    /// SHA-256 of the exact authenticated instance's Swagger response bytes.
    pub async fn swagger_digest(&self) -> Result<String> {
        Ok(self.schema().await?.digest.clone())
    }

    /// Configure only fields advertised by the installed auth-oidc plugin.
    pub async fn configure_oidc(&self, issuer: &str, client_secret: &SecretValue) -> Result<()> {
        self.schema().await?.require_ops(&[
            ("GET", "/plugins/{}"),
            ("PUT", "/plugins/{}/configuration"),
            ("POST", "/plugins/{}/actions/load"),
        ])?;
        let plugin = self.get("/rest/v0/plugins/auth-oidc").await?;
        let properties = plugin
            .pointer("/configurationSchema/properties")
            .and_then(Value::as_object)
            .filter(|properties| {
                properties.contains_key("clientId")
                    && properties.contains_key("clientSecret")
                    && (properties.contains_key("discoveryURL")
                        || properties.contains_key("issuer"))
            })
            .ok_or_else(|| {
                Error::UnsupportedCapability("XO auth-oidc configuration schema".into())
            })?;
        let secret = std::str::from_utf8(client_secret.expose_at_transport_boundary())
            .map_err(|_| Error::InvalidConfig("XO OIDC client secret is not UTF-8".into()))?;
        let discovery = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let mut configuration = serde_json::Map::new();
        for (key, value) in [
            ("discoveryURL", discovery.as_str()),
            ("issuer", issuer),
            ("clientId", "xen-orchestra"),
            ("clientSecret", secret),
            ("scope", "openid profile email groups"),
            ("usernameField", "preferred_username"),
            ("groupsField", "groups"),
        ] {
            if properties.contains_key(key) {
                configuration.insert(key.into(), Value::String(value.into()));
            }
        }
        self.send(
            reqwest::Method::PUT,
            "/rest/v0/plugins/auth-oidc/configuration",
            Some(&Value::Object(configuration)),
        )
        .await?;
        self.send(
            reqwest::Method::POST,
            "/rest/v0/plugins/auth-oidc/actions/load",
            None,
        )
        .await?;
        Ok(())
    }

    async fn collection(&self, collection: &str) -> Result<Vec<Value>> {
        timeout(self.deadline, async {
            self.schema()
                .await?
                .require_get(&format!("/{collection}"))?;
            let prefix = format!("/rest/v0/{collection}/");
            let response = self.get(&format!("/rest/v0/{collection}")).await?;
            let items = response
                .as_array()
                .ok_or_else(|| Error::Transport("XO collection is not an array".into()))?;
            let mut objects = Vec::with_capacity(items.len());
            for item in items {
                if item.get("id").is_some() {
                    object_id(item)?;
                    objects.push(item.clone());
                    continue;
                }
                let href = item
                    .as_str()
                    .or_else(|| item["href"].as_str())
                    .ok_or_else(|| {
                        Error::Transport("XO collection entry has no resource link".into())
                    })?;
                let id = href
                    .strip_prefix(&prefix)
                    .filter(|id| valid_id(id))
                    .ok_or_else(|| {
                        Error::Forbidden("XO collection link is outside its collection".into())
                    })?;
                self.schema()
                    .await?
                    .require_get(&format!("/{collection}/{{id}}"))?;
                let object = self.get(href).await?;
                if object["id"].as_str() != Some(id) {
                    return Err(Error::Conflict(
                        "XO resource identity disagrees with collection link".into(),
                    ));
                }
                objects.push(object);
            }
            Ok(objects)
        })
        .await
        .map_err(|_| Error::Timeout("XO inventory deadline".into()))?
    }

    /// Poll an existing task and return its result without exposing task error bodies.
    pub async fn wait_task(&self, id: &str) -> Result<Value> {
        if !valid_id(id) {
            return Err(Error::InvalidConfig("invalid XO task ID".into()));
        }
        let schema = self.schema().await?;
        schema.require_capability(VmCapability::TaskResults)?;
        let end = Instant::now() + TASK_DEADLINE;
        loop {
            let task = self.get(&format!("/rest/v0/tasks/{id}")).await?;
            match task["status"].as_str() {
                Some("success") => {
                    return task.get("result").cloned().ok_or_else(|| {
                        Error::AmbiguousOutcome(
                            "XO task result unreadable; reconcile before retry".into(),
                        )
                    });
                }
                Some("failure" | "interrupted" | "skipped") => {
                    return Err(Error::Conflict(format!(
                        "XO task {id} failed; inspect it in XO"
                    )));
                }
                Some("pending") if Instant::now() < end => sleep(Duration::from_secs(1)).await,
                Some("pending") => {
                    return Err(Error::Timeout(format!(
                        "XO task {id}; outcome unresolved, do not replay action"
                    )));
                }
                _ => {
                    return Err(Error::UnsupportedCapability(
                        "GET /tasks/{id}: unknown task status".into(),
                    ));
                }
            }
        }
    }
}

fn transport(error: reqwest::Error) -> Error {
    // Never propagate request URLs, server bodies, TLS internals or credentials.
    if error.is_timeout() {
        Error::Timeout("XO request deadline".into())
    } else {
        Error::Transport("XO HTTPS request failed".into())
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl Schema {
    fn operation(&self, path: &str, method: &str) -> Option<&Value> {
        let expected = normalize_path(path);
        let full = normalize_path(&format!("/rest/v0{path}"));
        self.document["paths"]
            .as_object()?
            .iter()
            .find(|(candidate, _)| {
                let candidate = normalize_path(candidate);
                candidate == expected || candidate == full
            })?
            .1
            .get(method)
    }

    fn require_op(&self, path: &str, method: &str) -> Result<()> {
        if self.operation(path, &method.to_ascii_lowercase()).is_some() {
            Ok(())
        } else {
            Err(self.unsupported(format!(
                "{method} {path} absent from authenticated XO schema"
            )))
        }
    }

    fn require_ops(&self, operations: &[(&str, &str)]) -> Result<()> {
        let missing: Vec<_> = operations
            .iter()
            .filter(|(method, path)| self.operation(path, &method.to_ascii_lowercase()).is_none())
            .map(|(method, path)| format!("{method} {path}"))
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(self.unsupported(format!(
                "{} absent from authenticated XO schema",
                missing.join(", ")
            )))
        }
    }

    fn request_property(&self, path: &str, method: &str, key: &str) -> bool {
        let Some(operation) = self.operation(path, &method.to_ascii_lowercase()) else {
            return false;
        };
        let Some(schema) = operation
            .get("requestBody")
            .and_then(|body| self.dereference(body))
            .and_then(|body| body.pointer("/content/application~1json/schema"))
            .and_then(|schema| self.dereference(schema))
        else {
            return false;
        };
        self.property(schema, key).is_some()
    }

    fn require_request_properties(&self, path: &str, method: &str, keys: &[&str]) -> Result<()> {
        self.require_op(path, method)?;
        for key in keys {
            if !self.request_property(path, method, key) {
                return Err(self.unsupported(format!(
                    "{method} {path}: request schema property {key} absent"
                )));
            }
        }
        Ok(())
    }

    fn require_response_properties(&self, path: &str, keys: &[&str]) -> Result<()> {
        self.require_get(path)?;
        for key in keys {
            if self
                .response_schema(path)
                .and_then(|schema| self.property(schema, key))
                .is_none()
            {
                return Err(
                    self.unsupported(format!("GET {path}: response schema property {key} absent"))
                );
            }
        }
        Ok(())
    }

    fn require_get(&self, path: &str) -> Result<()> {
        self.require_op(path, "GET")
    }

    fn unsupported(&self, missing: String) -> Error {
        Error::UnsupportedCapability(format!("{missing}; Swagger SHA-256 {}", self.digest))
    }

    fn dereference<'a>(&'a self, mut value: &'a Value) -> Option<&'a Value> {
        for _ in 0..16 {
            match value.get("$ref").and_then(Value::as_str) {
                None => return Some(value),
                Some(reference) => value = self.document.pointer(reference.strip_prefix('#')?)?,
            }
        }
        None
    }

    fn response_schema(&self, path: &str) -> Option<&Value> {
        let operation = self.operation(path, "get")?;
        let response = self.dereference(operation.get("responses")?.get("200")?)?;
        self.dereference(
            response
                .get("schema")
                .or_else(|| response.pointer("/content/application~1json/schema"))?,
        )
    }

    fn require_pool_association(&self, collection: &str) -> Result<()> {
        let path = format!("/{collection}/{{id}}");
        if self
            .response_schema(&path)
            .and_then(|schema| self.property(schema, "$pool"))
            .is_some_and(|property| property["type"] == "string")
        {
            Ok(())
        } else {
            Err(self.unsupported(format!(
                "GET {path}: schema-backed $pool association required"
            )))
        }
    }

    fn property<'a>(&'a self, schema: &'a Value, key: &str) -> Option<&'a Value> {
        self.property_at_depth(schema, key, 0)
    }

    fn property_at_depth<'a>(
        &'a self,
        schema: &'a Value,
        key: &str,
        depth: u8,
    ) -> Option<&'a Value> {
        if depth >= 16 {
            return None;
        }
        let schema = self.dereference(schema)?;
        schema
            .get("properties")
            .and_then(|value| value.get(key))
            .and_then(|value| self.dereference(value))
            .or_else(|| {
                schema
                    .get("allOf")?
                    .as_array()?
                    .iter()
                    .find_map(|value| self.property_at_depth(value, key, depth + 1))
            })
    }

    fn require_capability(&self, capability: VmCapability) -> Result<()> {
        match capability {
            VmCapability::CustomCloudInit => self.require_request_properties(
                "/pools/{pool}/actions/create_vm",
                "POST",
                &["cloud_config", "network_config"],
            ),
            VmCapability::ResourceSizing => self
                .require_request_properties(
                    "/pools/{pool}/actions/create_vm",
                    "POST",
                    &["cpus", "memory", "vdis", "vifs"],
                )
                .and_then(|()| self.require_response_properties("/vms/{id}", &["CPUs", "memory"])),
            VmCapability::TransactionalOwnership => {
                self.require_request_properties(
                    "/pools/{pool}/actions/create_vm",
                    "POST",
                    &["name_description"],
                )
                .and_then(|()| self.require_response_properties("/vms/{id}", &["name_description"]))
            }
            VmCapability::RequestReconciliation => self.require_get("/vms").and_then(|()| {
                self.require_response_properties("/vms/{id}", &["name_description"])
            }),
            VmCapability::OwnedDiskCleanup => self
                .require_op("/vms/{id}", "DELETE")
                .and_then(|()| self.require_op("/vms/{id}/actions/hard_shutdown", "POST"))
                .and_then(|()| self.require_get("/vms/{id}/vdis"))
                .and_then(|()| self.require_response_properties("/vdis/{id}", &["$VBDs"])),
            VmCapability::Tags => {
                let tags = self
                    .response_schema("/vms/{id}")
                    .and_then(|schema| self.property(schema, "tags"));
                if !tags.is_some_and(|schema| {
                    schema["type"] == "array" && schema["items"]["type"] == "string"
                }) {
                    return Err(self.unsupported("GET /vms/{id}: tags array schema".into()));
                }
                self.require_op("/vms/{id}/tags/{tag}", "PUT")
            }
            VmCapability::GuestAddresses => {
                let vm_schema = self.response_schema("/vms/{id}");
                let addresses = vm_schema.and_then(|schema| self.property(schema, "addresses"));
                if !addresses.is_some_and(|schema| {
                    schema["type"] == "object" && schema["additionalProperties"]["type"] == "string"
                }) {
                    return Err(
                        self.unsupported("GET /vms/{id}: guest addresses map schema".into())
                    );
                }
                self.require_response_properties("/vms/{id}", &["VIFs"])
                    .and_then(|()| self.require_get("/vifs/{id}"))
            }
            VmCapability::TaskResults => {
                let schema = self.response_schema("/tasks/{id}");
                if schema.is_some_and(|schema| {
                    self.property(schema, "status")
                        .is_some_and(|property| property["type"] == "string")
                        && self.property(schema, "result").is_some()
                }) {
                    Ok(())
                } else {
                    Err(self.unsupported("GET /tasks/{id}: task status and result schema".into()))
                }
            }
        }
    }
}

fn normalize_path(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if segment.starts_with('{') && segment.ends_with('}') {
                "{}"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn select<'a>(objects: &'a [Value], selector: &str, pool: Option<&str>) -> Result<&'a Value> {
    if pool.is_some()
        && objects
            .iter()
            .any(|object| object["$pool"].as_str().is_none_or(|id| !valid_id(id)))
    {
        return Err(Error::UnsupportedCapability(
            "XO inventory object lacks a valid observed $pool association".into(),
        ));
    }
    let in_pool = |object: &&Value| pool.is_none_or(|pool| object["$pool"].as_str() == Some(pool));
    // UUID wins over labels; names are exact and scoped to the resolved pool.
    let matches: Vec<_> = objects
        .iter()
        .filter(in_pool)
        .filter(|o| o["id"].as_str() == Some(selector))
        .collect();
    let matches = if matches.is_empty() {
        objects
            .iter()
            .filter(in_pool)
            .filter(|o| o["name_label"].as_str() == Some(selector))
            .collect()
    } else {
        matches
    };
    match matches.as_slice() {
        [object] => Ok(object),
        [] => Err(Error::Conflict(
            "selected XO inventory resource is missing or outside selected pool".into(),
        )),
        _ => Err(Error::Conflict(
            "selected XO inventory name is ambiguous; use its UUID".into(),
        )),
    }
}

fn object_id(object: &Value) -> Result<String> {
    object["id"]
        .as_str()
        .filter(|s| valid_id(s))
        .map(str::to_owned)
        .ok_or_else(|| Error::Transport("XO object has invalid ID".into()))
}

impl VmBackend for Client {
    async fn reconcile_human_access(
        &self,
        memberships: &[Membership],
        changed_subjects: &[String],
    ) -> Result<()> {
        self.schema().await?.require_ops(&[
            ("GET", "/users"),
            ("GET", "/users/{}"),
            ("DELETE", "/users/{}"),
            ("PATCH", "/users/{}"),
            ("GET", "/groups"),
            ("POST", "/groups"),
            ("PUT", "/groups/{}/users/{}"),
            ("DELETE", "/groups/{}/users/{}"),
            ("GET", "/acl-roles"),
            ("PUT", "/acl-roles/{}/groups/{}"),
        ])?;
        let managed_groups = ["infra-operators", "infra-viewers"];
        let mut groups = self.collection("groups").await?;
        for name in managed_groups {
            if !groups
                .iter()
                .any(|group| group["name"].as_str() == Some(name))
            {
                self.send(
                    reqwest::Method::POST,
                    "/rest/v0/groups",
                    Some(&json!({"name": name})),
                )
                .await?;
                groups = self.collection("groups").await?;
            }
        }
        let group_ids = managed_groups
            .map(|name| {
                groups
                    .iter()
                    .find(|group| group["name"].as_str() == Some(name))
                    .ok_or_else(|| {
                        Error::AmbiguousOutcome("XO managed group missing after creation".into())
                    })
                    .and_then(object_id)
            })
            .into_iter()
            .collect::<Result<Vec<_>>>()?;
        let roles = self.collection("acl-roles").await?;
        let role_ids = ["infra-operator", "infra-viewer"]
            .map(|name| {
                roles
                    .iter()
                    .find(|role| role["name"].as_str() == Some(name))
                    .ok_or_else(|| Error::Conflict("create XO ACL roles infra-operator and infra-viewer with the privileges your XO version supports, then rerun".into()))
                    .and_then(object_id)
            })
            .into_iter()
            .collect::<Result<Vec<_>>>()?;
        for (role, group) in role_ids.iter().zip(&group_ids) {
            self.send(
                reqwest::Method::PUT,
                &format!("/rest/v0/acl-roles/{role}/groups/{group}"),
                None,
            )
            .await?;
        }
        let users = self.collection("users").await?;
        for membership in memberships {
            let Some(user) = users
                .iter()
                .find(|user| user["name"].as_str() == Some(membership.username.as_str()))
            else {
                continue;
            };
            let user_id = object_id(user)?;
            let path = format!("/rest/v0/users/{user_id}");
            if changed_subjects.contains(&membership.subject_id) {
                self.send(reqwest::Method::DELETE, &path, None).await?;
                continue;
            }
            let permission = if membership
                .groups
                .iter()
                .any(|group| group == "infra-admins")
            {
                "admin"
            } else {
                "none"
            };
            self.send(
                reqwest::Method::PATCH,
                &path,
                Some(&json!({"permission": permission})),
            )
            .await?;
            for (name, group_id) in managed_groups.iter().zip(&group_ids) {
                let method = if membership.groups.iter().any(|group| group == *name) {
                    reqwest::Method::PUT
                } else {
                    reqwest::Method::DELETE
                };
                self.send(
                    method,
                    &format!("/rest/v0/groups/{group_id}/users/{user_id}"),
                    None,
                )
                .await?;
            }
        }
        Ok(())
    }

    async fn resolve_inventory(&self, selection: &InventorySelection) -> Result<ResolvedInventory> {
        timeout(self.deadline, async {
            let pools = self.collection("pools").await?;
            let pool_id = object_id(select(&pools, &selection.pool, None)?)?;
            let schema = self.schema().await?;
            for collection in ["vm-templates", "networks", "srs"] {
                schema.require_pool_association(collection)?;
            }
            let templates = self.collection("vm-templates").await?;
            let networks = self.collection("networks").await?;
            let srs = self.collection("srs").await?;
            Ok(ResolvedInventory {
                template_id: object_id(select(&templates, &selection.template, Some(&pool_id))?)?,
                network_id: object_id(select(&networks, &selection.network, Some(&pool_id))?)?,
                sr_id: object_id(select(&srs, &selection.sr, Some(&pool_id))?)?,
                pool_id,
            })
        })
        .await
        .map_err(|_| Error::Timeout("XO inventory resolution deadline".into()))?
    }

    async fn check_capabilities(
        &self,
        _inventory: &ResolvedInventory,
        required: &[VmCapability],
    ) -> Result<CapabilityEvidence> {
        let schema = self.schema().await?;
        for &capability in required {
            schema.require_capability(capability)?;
        }
        Ok(CapabilityEvidence {
            swagger_digest: schema.digest.clone(),
        })
    }

    async fn find_by_name(&self, pool_id: &str, name: &str) -> Result<Vec<VmInventoryEntry>> {
        self.schema().await?.require_pool_association("vms")?;
        let objects = self.collection("vms").await?;
        let mut entries = Vec::new();
        for object in objects {
            if object["$pool"].as_str().is_none_or(|id| !valid_id(id)) {
                return Err(Error::UnsupportedCapability(
                    "XO VM lacks a valid observed $pool association".into(),
                ));
            }
            if object["$pool"].as_str() == Some(pool_id)
                && object["name_label"].as_str() == Some(name)
            {
                let id = object_id(&object)?;
                entries.push(VmInventoryEntry {
                    id: VmId(id),
                    name: name.into(),
                    managed: self.managed_vm(&object).await?,
                });
            }
        }
        Ok(entries)
    }

    async fn find_by_request(&self, ownership: &Ownership) -> Result<Vec<ManagedVm>> {
        self.schema()
            .await?
            .require_capability(VmCapability::RequestReconciliation)?;
        let mut matches = Vec::new();
        for object in self.collection("vms").await? {
            if let Some(vm) = self.managed_vm(&object).await?
                && vm.ownership == *ownership
            {
                matches.push(vm);
            }
        }
        Ok(matches)
    }

    async fn create_stopped(&self, request: &CreateVmRequest) -> Result<ManagedVm> {
        self.check_capabilities(
            &request.inventory,
            &[
                VmCapability::CustomCloudInit,
                VmCapability::ResourceSizing,
                VmCapability::TransactionalOwnership,
                VmCapability::RequestReconciliation,
                VmCapability::TaskResults,
                VmCapability::Tags,
                VmCapability::GuestAddresses,
                VmCapability::OwnedDiskCleanup,
            ],
        )
        .await?;
        if request.ownership.deployment.0.len() != 64
            || !request
                .ownership
                .deployment
                .0
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || request.ownership.request_marker.is_empty()
            || request.ownership.request_marker.len() > 128
            || !request
                .ownership
                .request_marker
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || ![
                request.inventory.pool_id.as_str(),
                request.inventory.template_id.as_str(),
                request.inventory.network_id.as_str(),
                request.inventory.sr_id.as_str(),
            ]
            .into_iter()
            .all(valid_id)
            || request.resources.vcpus == 0
            || request.resources.memory_bytes == 0
            || request.resources.disk_bytes == 0
        {
            return Err(Error::InvalidConfig(
                "invalid XO VM creation request".into(),
            ));
        }
        let cloud_init = std::str::from_utf8(request.cloud_init.expose_at_transport_boundary())
            .map_err(|_| Error::InvalidConfig("cloud-init is not UTF-8".into()))?;
        let mut body = json!({
            "name_label": request.name,
            "name_description": format!(
                "xenkeep:v1:{}:{}",
                request.ownership.deployment.0,
                request.ownership.request_marker
            ),
            "template": request.inventory.template_id,
            "cpus": request.resources.vcpus,
            "memory": request.resources.memory_bytes,
            "boot": false,
            "vifs": [{"device":"0", "network":request.inventory.network_id}],
            "vdis": [{"userdevice":"0", "size":request.resources.disk_bytes, "sr":request.inventory.sr_id}],
            "cloud_config": cloud_init,
        });
        if let Some(network_config) = &request.network_config {
            body["network_config"] = json!(network_config);
        }
        let task = self
            .task_id(
                &format!(
                    "/rest/v0/pools/{}/actions/create_vm",
                    request.inventory.pool_id
                ),
                Some(&body),
            )
            .await?;
        let result = self.wait_task(&task).await?;
        let id = result
            .as_str()
            .or_else(|| result["id"].as_str())
            .filter(|id| valid_id(id))
            .ok_or_else(|| {
                Error::AmbiguousOutcome(
                    "XO create result unreadable; reconcile request marker".into(),
                )
            })?;
        self.tag_managed_vm(id).await?;
        let object = self.get(&format!("/rest/v0/vms/{id}")).await?;
        let vm = self
            .managed_vm(&object)
            .await?
            .ok_or_else(|| Error::Conflict("created VM lacks its ownership marker".into()))?;
        if vm.ownership != request.ownership {
            return Err(Error::Conflict(
                "created VM ownership marker does not match request".into(),
            ));
        }
        Ok(vm)
    }

    async fn start(&self, vm: &ManagedVm) -> Result<()> {
        if !valid_id(&vm.id.0) {
            return Err(Error::InvalidConfig("invalid XO VM ID".into()));
        }
        let object = self.get(&format!("/rest/v0/vms/{}", vm.id.0)).await?;
        let observed = self
            .managed_vm(&object)
            .await?
            .filter(|observed| observed.id == vm.id && observed.ownership == vm.ownership)
            .ok_or_else(|| Error::Forbidden("VM ownership changed before start".into()))?;
        self.tag_managed_vm(&vm.id.0).await?;
        if observed.power_state == VmPowerState::Running {
            return Ok(());
        }
        let task = self
            .task_id(&format!("/rest/v0/vms/{}/actions/start", vm.id.0), None)
            .await?;
        self.wait_task(&task).await.map(|_| ())
    }

    async fn guest_addresses(&self, vm: &VmId) -> Result<Vec<GuestAddress>> {
        if !valid_id(&vm.0) {
            return Err(Error::InvalidConfig("invalid XO VM ID".into()));
        }
        let schema = self.schema().await?;
        schema.require_capability(VmCapability::GuestAddresses)?;
        let object = self.get(&format!("/rest/v0/vms/{}", vm.0)).await?;
        if object["id"].as_str() != Some(&vm.0) {
            return Err(Error::Conflict("XO VM identity changed".into()));
        }
        let addresses = object["addresses"]
            .as_object()
            .ok_or_else(|| Error::Transport("XO guest address map is absent".into()))?;
        let mut interfaces = Vec::new();
        for value in object["VIFs"]
            .as_array()
            .ok_or_else(|| Error::Transport("XO VM VIF list is absent".into()))?
        {
            let href = value
                .as_str()
                .or_else(|| value["href"].as_str())
                .or_else(|| value["id"].as_str())
                .ok_or_else(|| Error::Transport("XO VIF reference is unreadable".into()))?;
            let id = href.strip_prefix("/rest/v0/vifs/").unwrap_or(href);
            if !valid_id(id) {
                return Err(Error::Forbidden(
                    "XO VIF link is outside its collection".into(),
                ));
            }
            let vif = self.get(&format!("/rest/v0/vifs/{id}")).await?;
            if vif["id"].as_str() != Some(id) {
                return Err(Error::Conflict(
                    "XO VIF identity disagrees with its link".into(),
                ));
            }
            interfaces.push((
                vif["device"].as_str().unwrap_or_default().to_owned(),
                vif["$network"].as_str().map(str::to_owned),
            ));
        }
        let mut result = Vec::with_capacity(addresses.len());
        for (device, value) in addresses {
            let address: IpAddr = value
                .as_str()
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| Error::Transport("invalid XO guest IP address".into()))?;
            if !result
                .iter()
                .any(|entry: &GuestAddress| entry.address == address)
            {
                let index = device.split('/').next().unwrap_or_default();
                let network_id = interfaces
                    .iter()
                    .find(|(vif_device, _)| vif_device == index)
                    .and_then(|(_, network)| network.clone());
                result.push(GuestAddress {
                    address,
                    network_id,
                });
            }
        }
        Ok(result)
    }

    async fn list_owned(&self, deployment: &DeploymentId) -> Result<Vec<ManagedVm>> {
        let schema = self.schema().await?;
        for capability in [
            VmCapability::RequestReconciliation,
            VmCapability::ResourceSizing,
            VmCapability::OwnedDiskCleanup,
        ] {
            schema.require_capability(capability)?;
        }
        let mut owned = Vec::new();
        for object in self.collection("vms").await? {
            if let Some(vm) = self.managed_vm(&object).await?
                && vm.ownership.deployment == *deployment
            {
                owned.push(vm);
            }
        }
        Ok(owned)
    }

    async fn destroy_owned(&self, vm: &ManagedVm) -> Result<()> {
        let schema = self.schema().await?;
        for capability in [
            VmCapability::RequestReconciliation,
            VmCapability::ResourceSizing,
            VmCapability::OwnedDiskCleanup,
        ] {
            schema.require_capability(capability)?;
        }
        if !valid_id(&vm.id.0) {
            return Err(Error::InvalidConfig("invalid XO VM ID".into()));
        }
        let Some(object) = self
            .get_optional(&format!("/rest/v0/vms/{}", vm.id.0))
            .await?
        else {
            return Ok(());
        };
        let observed = self
            .managed_vm(&object)
            .await?
            .filter(|observed| observed.id == vm.id && observed.ownership == vm.ownership)
            .ok_or_else(|| Error::Forbidden("VM ownership changed before deletion".into()))?;
        for disk in self.vm_disks(&vm.id.0).await? {
            if !disk["$VBDs"].as_array().is_some_and(|vbd| vbd.len() == 1) {
                return Err(Error::Forbidden(
                    "VM has a shared or foreign disk; refusing deletion".into(),
                ));
            }
        }
        if observed.power_state == VmPowerState::Running {
            let task = self
                .task_id(
                    &format!("/rest/v0/vms/{}/actions/hard_shutdown", vm.id.0),
                    None,
                )
                .await?;
            self.wait_task(&task).await?;
        }
        self.send(
            reqwest::Method::DELETE,
            &format!("/rest/v0/vms/{}", vm.id.0),
            None,
        )
        .await?;
        let end = Instant::now() + TASK_DEADLINE;
        loop {
            if self
                .get_optional(&format!("/rest/v0/vms/{}", vm.id.0))
                .await?
                .is_none()
            {
                return Ok(());
            }
            if Instant::now() >= end {
                return Err(Error::AmbiguousOutcome(
                    "XO VM deletion outcome unresolved; reconcile before retry".into(),
                ));
            }
            sleep(Duration::from_secs(1)).await;
        }
    }
}
