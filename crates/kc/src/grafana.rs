use crate::client::{http_client, parse_base_url, text};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use url::Url;
use xenkeep_core::{Error, Membership, Result, SecretValue, backend::DashboardBackend};

pub struct Client {
    http: reqwest::Client,
    base: Url,
    username: String,
    password: SecretValue,
}

fn malformed() -> Error {
    Error::Transport("invalid Grafana admin API response".into())
}

impl Client {
    pub fn new(
        base_url: &str,
        username: String,
        password: SecretValue,
        ca_bundle: Option<&[u8]>,
    ) -> Result<Self> {
        let base = parse_base_url(base_url)
            .map_err(|_| Error::InvalidConfig("invalid Grafana HTTPS origin".into()))?;
        if username.is_empty()
            || username.contains(':')
            || username.chars().any(char::is_control)
            || text(&password)?.is_empty()
        {
            return Err(Error::InvalidConfig("invalid Grafana credentials".into()));
        }
        Ok(Self {
            http: http_client(ca_bundle)?,
            base,
            username,
            password,
        })
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Result<reqwest::Response> {
        let mut url = self.base.clone();
        url.set_path(path);
        let mut request = self
            .http
            .request(method, url)
            .basic_auth(&self.username, Some(text(&self.password)?))
            .query(query);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(|_| Error::Transport("Grafana admin API request failed".into()))?;
        let status = response.status();
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(Error::Forbidden(
                "Grafana admin API denied the operation".into(),
            )),
            _ => Ok(response),
        }
    }

    async fn write(&self, method: Method, path: &str, body: Option<&Value>) -> Result<()> {
        let response = self.request(method, path, &[], body).await?;
        check_status(response.status())
    }
}

fn check_status(status: StatusCode) -> Result<()> {
    if !status.is_success() {
        return Err(Error::Transport(format!(
            "Grafana admin API HTTP {}",
            status.as_u16()
        )));
    }
    Ok(())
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

impl DashboardBackend for Client {
    async fn reconcile_human_access(
        &self,
        memberships: &[Membership],
        changed_subjects: &[String],
    ) -> Result<()> {
        for membership in memberships {
            if membership.username == self.username
                || !changed_subjects.contains(&membership.subject_id)
            {
                continue;
            }
            let response = self
                .request(
                    Method::GET,
                    "/api/users/lookup",
                    &[("loginOrEmail", &membership.username)],
                    None,
                )
                .await?;
            if response.status() == StatusCode::NOT_FOUND {
                continue;
            }
            check_status(response.status())?;
            let user = bounded_json(response).await?;
            let id = user
                .get("id")
                .and_then(Value::as_u64)
                .ok_or_else(malformed)?;
            let role = [
                ("infra-admins", "Admin"),
                ("infra-operators", "Editor"),
                ("infra-viewers", "Viewer"),
            ]
            .into_iter()
            .find(|(group, _)| membership.groups.iter().any(|g| g.as_str() == *group))
            .map(|(_, role)| role);
            let Some(role) = role else {
                self.write(
                    Method::POST,
                    &format!("/api/admin/users/{id}/disable"),
                    None,
                )
                .await?;
                continue;
            };
            if user
                .get("isDisabled")
                .and_then(Value::as_bool)
                .ok_or_else(malformed)?
            {
                self.write(Method::POST, &format!("/api/admin/users/{id}/enable"), None)
                    .await?;
            }
            self.write(
                Method::PATCH,
                &format!("/api/org/users/{id}"),
                Some(&json!({"role": role})),
            )
            .await?;
            self.write(Method::POST, &format!("/api/admin/users/{id}/logout"), None)
                .await?;
        }
        Ok(())
    }
}
