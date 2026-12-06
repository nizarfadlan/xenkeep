use crate::client::{AdminAuth, Client, Session, field, invalid, malformed, name, text};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;
use xenkeep_core::{backend::IdentityBackend, *};

fn matches(actual: &Value, desired: &Value) -> bool {
    match (actual, desired) {
        (Value::Object(actual), Value::Object(desired)) => desired
            .iter()
            .all(|(key, value)| actual.get(key).is_some_and(|actual| matches(actual, value))),
        (Value::Array(actual), Value::Array(desired)) => {
            actual.len() == desired.len() && desired.iter().all(|v| actual.contains(v))
        }
        _ => actual == desired,
    }
}

fn merge(actual: &mut Value, desired: &Value) {
    if let (Some(actual), Some(desired)) = (actual.as_object_mut(), desired.as_object()) {
        for (key, value) in desired {
            if let Some(current) = actual
                .get_mut(key)
                .filter(|current| current.is_object() && value.is_object())
            {
                merge(current, value);
            } else {
                actual.insert(key.clone(), value.clone());
            }
        }
    }
}

fn unique(values: Vec<Value>, key: &str, expected: &str) -> Result<Option<Value>> {
    let mut matching = values
        .into_iter()
        .filter(|v| v.get(key).and_then(Value::as_str) == Some(expected));
    let first = matching.next();
    if matching.next().is_some() {
        return Err(Error::Conflict("ambiguous Keycloak resource name".into()));
    }
    Ok(first)
}

impl Session<'_> {
    async fn update(&self, path: &[&str], mut current: Value, desired: &Value) -> Result<Value> {
        if !matches(&current, desired) {
            merge(&mut current, desired);
            // Never send a server-returned credential representation back on an ordinary update.
            if let Some(object) = current.as_object_mut() {
                object.remove("secret");
                object.remove("credentials");
            }
            self.write(Method::PUT, path, Some(&current)).await?;
            current = self.get(path).await?.ok_or_else(malformed)?;
            if !matches(&current, desired) {
                return Err(Error::Conflict(
                    "Keycloak update read-back differs from requested resource".into(),
                ));
            }
        }
        Ok(current)
    }

    async fn named(
        &self,
        collection: &[&str],
        identity: (&str, &str),
        desired: &Value,
        create: &Value,
        paged: bool,
        query: &[(&str, String)],
    ) -> Result<Value> {
        let (key, expected) = identity;
        let current = unique(self.list(collection, query, paged).await?, key, expected)?;
        let current = if let Some(current) = current {
            current
        } else {
            let (status, _) = self
                .raw(Method::POST, collection, &[], Some(create))
                .await?;
            if !status.is_success() && status != StatusCode::CONFLICT {
                return Err(malformed());
            }
            let current = unique(self.list(collection, query, paged).await?, key, expected)?
                .ok_or_else(|| {
                    Error::Conflict("Keycloak create did not produce the requested resource".into())
                })?;
            let id = field(&current, "id")?;
            let mut path = collection.to_vec();
            path.push(id);
            let current = self.get(&path).await?.ok_or_else(malformed)?;
            if status == StatusCode::CONFLICT && !matches(&current, desired) {
                return Err(Error::Conflict(
                    "Keycloak concurrent create has incompatible settings".into(),
                ));
            }
            current
        };
        let id = field(&current, "id")?;
        let mut path = collection.to_vec();
        path.push(id);
        // List representations can be brief; always compare the full individual resource.
        let full = self.get(&path).await?.ok_or_else(malformed)?;
        self.update(&path, full, desired).await
    }
}
impl Client {
    pub async fn remove_bootstrap_admin(&self) -> Result<()> {
        let AdminAuth::Bootstrap { username, .. } = &self.auth else {
            return Err(Error::Forbidden(
                "bootstrap admin removal requires bootstrap credentials".into(),
            ));
        };
        let session = self.session().await?;
        let (status, response) = session
            .raw(
                Method::GET,
                &["admin", "realms", "master", "users"],
                &[("username", username.clone()), ("exact", "true".into())],
                None,
            )
            .await?;
        if status != StatusCode::OK {
            return Err(malformed());
        }
        let Value::Array(users) = response else {
            return Err(malformed());
        };
        let Some(user) = unique(users, "username", username)? else {
            return Ok(());
        };
        let (status, _) = session
            .raw(
                Method::DELETE,
                &["admin", "realms", "master", "users", field(&user, "id")?],
                &[],
                None,
            )
            .await?;
        match status {
            StatusCode::NO_CONTENT | StatusCode::NOT_FOUND => Ok(()),
            _ => Err(malformed()),
        }
    }
}

fn validate(resources: &RealmResources) -> Result<()> {
    name(&resources.realm)?;
    let mut groups = BTreeSet::new();
    for group in &resources.groups {
        name(group)?;
        if !groups.insert(group.as_str()) {
            return Err(invalid());
        }
    }
    let mut clients = BTreeSet::new();
    let mut secret_paths = BTreeSet::new();
    for client in &resources.clients {
        name(&client.client_id)?;
        if !clients.insert(client.client_id.as_str())
            || client.confidential != client.secret_path.is_some()
            || (!client.confidential && (!client.pkce_s256 || client.service_account))
            || (client.service_account && !client.redirect_uris.is_empty())
            || (!client.service_account && client.redirect_uris.is_empty())
        {
            return Err(invalid());
        }
        if let Some(path) = &client.secret_path
            && (!secret_paths.insert((&path.mount, &path.path))
                || path.mount.is_empty()
                || path.path.is_empty()
                || path.mount.split('/').chain(path.path.split('/')).any(|p| {
                    p.is_empty() || matches!(p, "." | "..") || p.chars().any(char::is_control)
                }))
        {
            return Err(invalid());
        }
        let mut redirects = BTreeSet::new();
        for redirect in &client.redirect_uris {
            let url = Url::parse(redirect).map_err(|_| invalid())?;
            let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            if !redirects.insert(redirect)
                || redirect.contains('*')
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
                || url.query().is_some()
                || (url.scheme() != "https"
                    && !(url.scheme() == "http" && loopback && url.port().is_some()))
                || (!client.confidential && !loopback)
            {
                return Err(invalid());
            }
        }
    }
    let mut users = BTreeSet::new();
    for user in &resources.users {
        name(&user.username)?;
        let email: Vec<_> = user.email.split('@').collect();
        if !users.insert(&user.username)
            || email.len() != 2
            || email.iter().any(|part| part.is_empty())
            || !email[1].contains('.')
            || user.email.chars().any(char::is_whitespace)
            || user.email.chars().any(char::is_control)
            || text(&user.initial_password)?.is_empty()
            || user.groups.iter().any(|g| !groups.contains(g.as_str()))
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn client_settings(client: &IdentityClient) -> Value {
    json!({"clientId":client.client_id, "enabled":true, "protocol":"openid-connect", "publicClient":!client.confidential,
        "clientAuthenticatorType":"client-secret", "standardFlowEnabled":!client.service_account,
        "directAccessGrantsEnabled":false, "implicitFlowEnabled":false, "serviceAccountsEnabled":client.service_account,
        "fullScopeAllowed":client.service_account, "redirectUris":client.redirect_uris, "webOrigins":[],
        "attributes":{"pkce.code.challenge.method":if client.pkce_s256 { "S256" } else { "" }}})
}

impl IdentityBackend for Client {
    async fn reconcile_realm(&self, resources: &RealmResources) -> Result<Vec<IdentitySecret>> {
        self.check_realm(&resources.realm)?;
        validate(resources)?;
        let session = self.session().await?;
        let realm = resources.realm.as_str();
        let root = ["admin", "realms", realm];
        let desired =
            json!({"realm":realm,"enabled":true,"sslRequired":"all","accessTokenLifespan":300});
        let current = session.get(&root).await?;
        let current = if let Some(current) = current {
            current
        } else {
            let (status, _) = session
                .raw(Method::POST, &["admin", "realms"], &[], Some(&desired))
                .await?;
            if !status.is_success() && status != StatusCode::CONFLICT {
                return Err(malformed());
            }
            let current = session.get(&root).await?.ok_or_else(malformed)?;
            if status == StatusCode::CONFLICT && !matches(&current, &desired) {
                return Err(Error::Conflict(
                    "concurrently created Keycloak realm differs".into(),
                ));
            }
            current
        };
        session.update(&root, current, &desired).await?;
        let mut groups = BTreeMap::new();
        for group in &resources.groups {
            let desired = json!({"name":group});
            let found = session
                .named(
                    &["admin", "realms", realm, "groups"],
                    ("name", group),
                    &desired,
                    &desired,
                    true,
                    &[("search", group.clone()), ("exact", "true".into())],
                )
                .await?;
            if field(&found, "path")? != format!("/{group}") {
                return Err(Error::Conflict(
                    "managed Keycloak group is not a root group".into(),
                ));
            }
            groups.insert(group.as_str(), field(&found, "id")?.to_owned());
        }
        let desired_scope = json!({"name":"groups","protocol":"openid-connect","attributes":{"include.in.token.scope":"true","display.on.consent.screen":"true"}});
        let scope = session
            .named(
                &["admin", "realms", realm, "client-scopes"],
                ("name", "groups"),
                &desired_scope,
                &desired_scope,
                false,
                &[],
            )
            .await?;
        let scope_id = field(&scope, "id")?;
        for (mapper_name, provider, attribute, claim) in [
            ("groups", "oidc-group-membership-mapper", None, "groups"),
            (
                "preferred_username",
                "oidc-usermodel-property-mapper",
                Some("username"),
                "preferred_username",
            ),
            (
                "email",
                "oidc-usermodel-property-mapper",
                Some("email"),
                "email",
            ),
        ] {
            let mut mapper = json!({"name":mapper_name,"protocol":"openid-connect","protocolMapper":provider,"consentRequired":false,
                "config":{"claim.name":claim,"id.token.claim":"true","access.token.claim":"true","userinfo.token.claim":"true"}});
            if let Some(attribute) = attribute {
                mapper["config"]["user.attribute"] = json!(attribute);
                mapper["config"]["jsonType.label"] = json!("String");
            } else {
                mapper["config"]["full.path"] = json!("false");
            }
            session
                .named(
                    &[
                        "admin",
                        "realms",
                        realm,
                        "client-scopes",
                        scope_id,
                        "protocol-mappers",
                        "models",
                    ],
                    ("name", mapper_name),
                    &mapper,
                    &mapper,
                    false,
                    &[],
                )
                .await?;
        }
        let mut secrets = Vec::new();
        for client in &resources.clients {
            let desired = client_settings(client);
            let found = session
                .named(
                    &["admin", "realms", realm, "clients"],
                    ("clientId", &client.client_id),
                    &desired,
                    &desired,
                    true,
                    &[("clientId", client.client_id.clone())],
                )
                .await?;
            let id = field(&found, "id")?;
            let scopes = session
                .list(
                    &[
                        "admin",
                        "realms",
                        realm,
                        "clients",
                        id,
                        "default-client-scopes",
                    ],
                    &[],
                    false,
                )
                .await?;
            if !scopes
                .iter()
                .any(|scope| scope.get("id").and_then(Value::as_str) == Some(scope_id))
            {
                session
                    .write(
                        Method::PUT,
                        &[
                            "admin",
                            "realms",
                            realm,
                            "clients",
                            id,
                            "default-client-scopes",
                            scope_id,
                        ],
                        None,
                    )
                    .await?;
                let scopes = session
                    .list(
                        &[
                            "admin",
                            "realms",
                            realm,
                            "clients",
                            id,
                            "default-client-scopes",
                        ],
                        &[],
                        false,
                    )
                    .await?;
                if !scopes
                    .iter()
                    .any(|scope| scope.get("id").and_then(Value::as_str) == Some(scope_id))
                {
                    return Err(Error::Conflict(
                        "Keycloak groups scope attachment was not retained".into(),
                    ));
                }
            }
            if client.service_account {
                reconcile_service_account(&session, realm, id).await?;
            }
            if let Some(path) = &client.secret_path {
                // GET uses the internal UUID; POST here would rotate an existing client secret.
                let credential = session
                    .get(&["admin", "realms", realm, "clients", id, "client-secret"])
                    .await?
                    .ok_or_else(malformed)?;
                secrets.push(IdentitySecret {
                    path: path.clone(),
                    value: SecretValue::new(field(&credential, "value")?.as_bytes().to_vec()),
                });
            }
        }
        for user in &resources.users {
            let desired = json!({"username":user.username,"email":user.email});
            let mut create = desired.clone();
            create["enabled"] = json!(true);
            create["requiredActions"] = json!(["UPDATE_PASSWORD"]);
            create["credentials"] =
                json!([{"type":"password","value":text(&user.initial_password)?,"temporary":true}]);
            let found = session
                .named(
                    &["admin", "realms", realm, "users"],
                    ("username", &user.username),
                    &desired,
                    &create,
                    true,
                    &[
                        ("username", user.username.clone()),
                        ("exact", "true".into()),
                    ],
                )
                .await?;
            let id = field(&found, "id")?;
            let current = session
                .list(
                    &["admin", "realms", realm, "users", id, "groups"],
                    &[],
                    true,
                )
                .await?;
            for (group, group_id) in &groups {
                let has_group = current
                    .iter()
                    .any(|g| g.get("id").and_then(Value::as_str) == Some(group_id.as_str()));
                let wanted = user.groups.iter().any(|g| g.as_str() == *group);
                if has_group != wanted {
                    session
                        .write(
                            if wanted { Method::PUT } else { Method::DELETE },
                            &["admin", "realms", realm, "users", id, "groups", group_id],
                            None,
                        )
                        .await?;
                }
            }
            let actual = session
                .list(
                    &["admin", "realms", realm, "users", id, "groups"],
                    &[],
                    true,
                )
                .await?;
            for (group, group_id) in &groups {
                if actual
                    .iter()
                    .any(|g| g.get("id").and_then(Value::as_str) == Some(group_id.as_str()))
                    != user.groups.iter().any(|g| g.as_str() == *group)
                {
                    return Err(Error::Conflict(
                        "Keycloak membership read-back differs".into(),
                    ));
                }
            }
        }
        Ok(secrets)
    }

    async fn user_exists(&self, realm: &str, username: &str) -> Result<bool> {
        self.check_realm(realm)?;
        name(username)?;
        let session = self.session().await?;
        if session.get(&["admin", "realms", realm]).await?.is_none() {
            return Ok(false);
        }
        Ok(unique(
            session
                .list(
                    &["admin", "realms", realm, "users"],
                    &[("username", username.into()), ("exact", "true".into())],
                    true,
                )
                .await?,
            "username",
            username,
        )?
        .is_some())
    }

    async fn logout_subject(&self, realm: &str, subject_id: &str) -> Result<()> {
        self.check_realm(realm)?;
        name(subject_id)?;
        let (status, _) = self
            .session()
            .await?
            .raw(
                Method::POST,
                &["admin", "realms", realm, "users", subject_id, "logout"],
                &[],
                None,
            )
            .await?;
        match status {
            StatusCode::NO_CONTENT | StatusCode::NOT_FOUND => Ok(()),
            _ => Err(malformed()),
        }
    }

    async fn authoritative_memberships(&self, realm: &str) -> Result<Vec<Membership>> {
        self.check_realm(realm)?;
        let session = self.session().await?;
        let users = session
            .list(&["admin", "realms", realm, "users"], &[], true)
            .await?;
        let mut memberships = Vec::new();
        for user in users {
            if user
                .get("serviceAccountClientId")
                .and_then(Value::as_str)
                .is_some()
            {
                continue;
            }
            let id = field(&user, "id")?;
            let username = field(&user, "username")?;
            let mut groups = Vec::new();
            if user
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or_else(malformed)?
            {
                for group in session
                    .list(
                        &["admin", "realms", realm, "users", id, "groups"],
                        &[],
                        true,
                    )
                    .await?
                {
                    let name = field(&group, "name")?;
                    if field(&group, "path")? == format!("/{name}") {
                        groups.push(name.to_owned());
                    }
                }
            }
            groups.sort();
            groups.dedup();
            memberships.push(Membership {
                subject_id: id.into(),
                username: username.into(),
                groups,
            });
        }
        memberships.sort_by(|a, b| a.subject_id.cmp(&b.subject_id));
        Ok(memberships)
    }
}

async fn reconcile_service_account(
    session: &Session<'_>,
    realm: &str,
    client_uuid: &str,
) -> Result<()> {
    let user = session
        .get(&[
            "admin",
            "realms",
            realm,
            "clients",
            client_uuid,
            "service-account-user",
        ])
        .await?
        .ok_or_else(malformed)?;
    let user_id = field(&user, "id")?;
    let management = unique(
        session
            .list(
                &["admin", "realms", realm, "clients"],
                &[("clientId", "realm-management".into())],
                true,
            )
            .await?,
        "clientId",
        "realm-management",
    )?
    .ok_or_else(malformed)?;
    let management_id = field(&management, "id")?;
    // These are realm-local Admin REST roles, never master admin or realm-admin.
    let mut desired = Vec::new();
    for role in [
        "manage-realm",
        "manage-clients",
        "manage-users",
        "query-users",
        "query-groups",
        "query-clients",
    ] {
        desired.push(
            session
                .get(&[
                    "admin",
                    "realms",
                    realm,
                    "clients",
                    management_id,
                    "roles",
                    role,
                ])
                .await?
                .ok_or_else(|| {
                    Error::UnsupportedCapability(
                        "Keycloak realm-management role required for reconciliation is unavailable"
                            .into(),
                    )
                })?,
        );
    }
    let path = [
        "admin",
        "realms",
        realm,
        "users",
        user_id,
        "role-mappings",
        "clients",
        management_id,
    ];
    let current = session.list(&path, &[], false).await?;
    let extra: Vec<_> = current
        .iter()
        .filter(|r| !desired.iter().any(|d| d.get("id") == r.get("id")))
        .cloned()
        .collect();
    if !extra.is_empty() {
        session
            .write(Method::DELETE, &path, Some(&json!(extra)))
            .await?;
    }
    let missing: Vec<_> = desired
        .iter()
        .filter(|r| !current.iter().any(|d| d.get("id") == r.get("id")))
        .cloned()
        .collect();
    if !missing.is_empty() {
        session
            .write(Method::POST, &path, Some(&json!(missing)))
            .await?;
    }
    let current = session.list(&path, &[], false).await?;
    if current.len() != desired.len()
        || desired
            .iter()
            .any(|r| !current.iter().any(|d| d.get("id") == r.get("id")))
    {
        return Err(Error::Conflict(
            "Keycloak service account role read-back differs".into(),
        ));
    }
    let realm_roles = session
        .list(
            &[
                "admin",
                "realms",
                realm,
                "users",
                user_id,
                "role-mappings",
                "realm",
            ],
            &[],
            false,
        )
        .await?;
    if !realm_roles.is_empty() {
        // Default realm roles may contain composites; remove them rather than inherit an unbounded grant.
        session
            .write(
                Method::DELETE,
                &[
                    "admin",
                    "realms",
                    realm,
                    "users",
                    user_id,
                    "role-mappings",
                    "realm",
                ],
                Some(&json!(realm_roles)),
            )
            .await?;
        if !session
            .list(
                &[
                    "admin",
                    "realms",
                    realm,
                    "users",
                    user_id,
                    "role-mappings",
                    "realm",
                ],
                &[],
                false,
            )
            .await?
            .is_empty()
        {
            return Err(Error::Conflict(
                "Keycloak service account retains realm roles".into(),
            ));
        }
    }
    let mappings = session
        .get(&["admin", "realms", realm, "users", user_id, "role-mappings"])
        .await?
        .ok_or_else(malformed)?;
    if let Some(clients) = mappings.get("clientMappings").and_then(Value::as_object) {
        for mapping in clients.values() {
            let id = field(mapping, "id")?;
            if id != management_id {
                let roles = mapping
                    .get("mappings")
                    .and_then(Value::as_array)
                    .ok_or_else(malformed)?;
                if !roles.is_empty() {
                    session
                        .write(
                            Method::DELETE,
                            &[
                                "admin",
                                "realms",
                                realm,
                                "users",
                                user_id,
                                "role-mappings",
                                "clients",
                                id,
                            ],
                            Some(&json!(roles)),
                        )
                        .await?;
                    if !session
                        .list(
                            &[
                                "admin",
                                "realms",
                                realm,
                                "users",
                                user_id,
                                "role-mappings",
                                "clients",
                                id,
                            ],
                            &[],
                            false,
                        )
                        .await?
                        .is_empty()
                    {
                        return Err(Error::Conflict(
                            "Keycloak service account retains unrelated client roles".into(),
                        ));
                    }
                }
            }
        }
    }
    for group in session
        .list(
            &["admin", "realms", realm, "users", user_id, "groups"],
            &[],
            true,
        )
        .await?
    {
        session
            .write(
                Method::DELETE,
                &[
                    "admin",
                    "realms",
                    realm,
                    "users",
                    user_id,
                    "groups",
                    field(&group, "id")?,
                ],
                None,
            )
            .await?;
    }
    if !session
        .list(
            &["admin", "realms", realm, "users", user_id, "groups"],
            &[],
            true,
        )
        .await?
        .is_empty()
    {
        return Err(Error::Conflict(
            "Keycloak service account retains inherited group roles".into(),
        ));
    }
    Ok(())
}
