use reqwest::{Method, StatusCode, header::HeaderValue};
use serde_json::Value;
use std::{collections::BTreeSet, time::Duration};
use url::Url;
use xenkeep_core::{Error, Result, SecretValue};

#[derive(Debug)]
pub enum AdminAuth {
    Bootstrap {
        username: String,
        password: SecretValue,
    },
    ServiceAccount {
        client_id: String,
        client_secret: SecretValue,
    },
}

pub struct Client {
    http: reqwest::Client,
    base: Url,
    pub(crate) realm: String,
    pub(crate) auth: AdminAuth,
}

pub(crate) struct Session<'a> {
    client: &'a Client,
    token: HeaderValue,
}

pub(crate) fn invalid() -> Error {
    Error::InvalidConfig("invalid Keycloak request".into())
}
pub(crate) fn malformed() -> Error {
    Error::Transport("invalid Keycloak response".into())
}
pub(crate) fn text(secret: &SecretValue) -> Result<&str> {
    std::str::from_utf8(secret.expose_at_transport_boundary()).map_err(|_| invalid())
}
pub(crate) fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(malformed)
}
pub(crate) fn name(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 255
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        || matches!(value, "." | "..")
    {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) fn http_client(ca_bundle: Option<&[u8]>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(pem) = ca_bundle {
        let certificates = reqwest::Certificate::from_pem_bundle(pem).map_err(|_| invalid())?;
        if certificates.is_empty() {
            return Err(invalid());
        }
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
    }
    builder.build().map_err(|_| malformed())
}

pub(crate) fn parse_base_url(value: &str) -> Result<Url> {
    let base = Url::parse(value).map_err(|_| invalid())?;
    if base.scheme() != "https"
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(base)
}

/// Read-only discovery without administrator credentials, validating the issuer.
pub async fn discovery_ready(base: &str, realm: &str, ca_bundle: Option<&[u8]>) -> Result<bool> {
    name(realm)?;
    discovery(&http_client(ca_bundle)?, &parse_base_url(base)?, realm).await
}

async fn discovery(http: &reqwest::Client, base: &Url, realm: &str) -> Result<bool> {
    let mut issuer = base.clone();
    issuer
        .path_segments_mut()
        .map_err(|_| invalid())?
        .clear()
        .extend(["realms", realm]);
    let mut url = issuer.clone();
    url.path_segments_mut()
        .map_err(|_| invalid())?
        .extend([".well-known", "openid-configuration"]);
    let response = http
        .get(url)
        .send()
        .await
        .map_err(|_| Error::Transport("Keycloak discovery failed".into()))?;
    if !response.status().is_success() {
        return Ok(false);
    }
    let body = bounded_json(response).await?;
    Ok(field(&body, "issuer")? == issuer.as_str())
}

impl Client {
    pub fn new(
        base_url: &str,
        realm: &str,
        auth: AdminAuth,
        ca_bundle: Option<&[u8]>,
    ) -> Result<Self> {
        name(realm)?;
        let base = parse_base_url(base_url)?;
        match &auth {
            AdminAuth::Bootstrap { username, password } => {
                name(username)?;
                if text(password)?.is_empty() {
                    return Err(invalid());
                }
            }
            AdminAuth::ServiceAccount {
                client_id,
                client_secret,
            } => {
                name(client_id)?;
                if text(client_secret)?.is_empty() {
                    return Err(invalid());
                }
            }
        }
        Ok(Self {
            http: http_client(ca_bundle)?,
            base,
            realm: realm.into(),
            auth,
        })
    }

    pub(crate) fn check_realm(&self, realm: &str) -> Result<()> {
        if realm != self.realm {
            return Err(Error::Forbidden(
                "Keycloak realm is outside the configured scope".into(),
            ));
        }
        Ok(())
    }

    fn url(&self, parts: &[&str]) -> Result<Url> {
        if parts
            .iter()
            .any(|p| p.is_empty() || matches!(*p, "." | "..") || p.chars().any(char::is_control))
        {
            return Err(invalid());
        }
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| invalid())?
            .clear()
            .extend(parts);
        Ok(url)
    }

    pub(crate) async fn session(&self) -> Result<Session<'_>> {
        let (realm, form) = match &self.auth {
            // Only the temporary master bootstrap administrator uses admin-cli's password grant.
            AdminAuth::Bootstrap { username, password } => (
                "master",
                vec![
                    ("grant_type", "password"),
                    ("client_id", "admin-cli"),
                    ("username", username.as_str()),
                    ("password", text(password)?),
                ],
            ),
            AdminAuth::ServiceAccount {
                client_id,
                client_secret,
            } => (
                self.realm.as_str(),
                vec![
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id.as_str()),
                    ("client_secret", text(client_secret)?),
                ],
            ),
        };
        let response = self
            .http
            .post(self.url(&["realms", realm, "protocol", "openid-connect", "token"])?)
            .form(&form)
            .send()
            .await
            .map_err(|_| Error::Transport("Keycloak authentication request failed".into()))?;
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED
            || status == StatusCode::FORBIDDEN
            || status == StatusCode::BAD_REQUEST
        {
            return Err(Error::Forbidden("Keycloak authentication denied".into()));
        }
        if !status.is_success() {
            return Err(Error::Transport(format!(
                "Keycloak authentication HTTP {}",
                status.as_u16()
            )));
        }
        let body = bounded_json(response).await?;
        if !field(&body, "token_type")?.eq_ignore_ascii_case("Bearer") {
            return Err(malformed());
        }
        let mut token = HeaderValue::from_str(&format!("Bearer {}", field(&body, "access_token")?))
            .map_err(|_| malformed())?;
        token.set_sensitive(true);
        Ok(Session {
            client: self,
            token,
        })
    }

    /// Discovery is read-only and validates the issuer, not just an HTTP success.
    pub async fn discovery_ready(&self) -> Result<bool> {
        discovery(&self.http, &self.base, &self.realm).await
    }
}

async fn bounded_json(mut response: reqwest::Response) -> Result<Value> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| malformed())? {
        if bytes.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err(malformed());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| malformed())
}

impl Session<'_> {
    pub(crate) async fn raw(
        &self,
        method: Method,
        path: &[&str],
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<(StatusCode, Value)> {
        let writing = method != Method::GET;
        let mut request = self
            .client
            .http
            .request(method, self.client.url(path)?)
            .header(reqwest::header::AUTHORIZATION, self.token.clone())
            .query(query);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(|error| {
            if writing {
                Error::AmbiguousOutcome("Keycloak write response lost; reread before retry".into())
            } else if error.is_timeout() {
                Error::Timeout("Keycloak read deadline exceeded".into())
            } else {
                Error::Transport("Keycloak read request failed".into())
            }
        })?;
        let status = response.status();
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(Error::Forbidden(
                    "Keycloak Admin REST denied the operation".into(),
                ));
            }
            StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::NO_CONTENT
            | StatusCode::CREATED => return Ok((status, Value::Null)),
            _ if !status.is_success() => {
                return Err(if writing && status.is_server_error() {
                    Error::AmbiguousOutcome(format!(
                        "Keycloak write HTTP {}; reread before retry",
                        status.as_u16()
                    ))
                } else {
                    Error::Transport(format!("Keycloak Admin REST HTTP {}", status.as_u16()))
                });
            }
            _ => {}
        }
        Ok((status, bounded_json(response).await?))
    }

    pub(crate) async fn get(&self, path: &[&str]) -> Result<Option<Value>> {
        let (status, value) = self.raw(Method::GET, path, &[], None).await?;
        match status {
            StatusCode::OK => Ok(Some(value)),
            StatusCode::NOT_FOUND => Ok(None),
            _ => Err(malformed()),
        }
    }

    pub(crate) async fn write(
        &self,
        method: Method,
        path: &[&str],
        body: Option<&Value>,
    ) -> Result<()> {
        let (status, _) = self.raw(method, path, &[], body).await?;
        if !status.is_success() {
            return Err(Error::Conflict(
                "Keycloak resource changed or disappeared".into(),
            ));
        }
        Ok(())
    }

    pub(crate) async fn list(
        &self,
        path: &[&str],
        query: &[(&str, String)],
        paged: bool,
    ) -> Result<Vec<Value>> {
        let mut all = Vec::new();
        let mut seen = BTreeSet::new();
        for page in 0..1000 {
            let mut query = query.to_vec();
            if paged {
                query.extend([("first", (page * 100).to_string()), ("max", "100".into())]);
            }
            let (status, value) = self.raw(Method::GET, path, &query, None).await?;
            if status != StatusCode::OK {
                return Err(malformed());
            }
            let values = value.as_array().ok_or_else(malformed)?;
            for value in values {
                if !seen.insert(field(value, "id")?.to_owned()) {
                    return Err(Error::Conflict(
                        "Keycloak pagination returned a duplicate resource".into(),
                    ));
                }
            }
            let done = !paged || values.len() < 100;
            all.extend(values.iter().cloned());
            if done {
                return Ok(all);
            }
        }
        Err(Error::Conflict(
            "Keycloak pagination exceeded the bounded inventory limit".into(),
        ))
    }
}
