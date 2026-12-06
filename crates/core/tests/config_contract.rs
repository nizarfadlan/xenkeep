use xenkeep_core::{Config, Operation, Plan, PlannedAction, SecretValue};

fn example() -> serde_yaml::Value {
    serde_yaml::from_str(
        r#"
xo:
  url: https://xo.invalid
  token_path: xenkeep/login/xo
  pool: disposable
  template: debian-test
  network: management
  sr: local-test
dns:
  cidr: 192.0.2.0/24
  resolver: 192.0.2.10
secrets:
  addr: https://bao.invalid:8200
management:
  user: operator
  identity_ref: keyring:xenkeep/test-ssh
  known_hosts: /tmp/known_hosts
infra:
  host: infra01
  address: 192.0.2.10
  profile: small
profiles:
  small: {vcpu: 1, memory_gb: 1, disk_gb: 8}
vms:
  - {name: app01, profile: small}
stages: {infra: none, idp: none, oidc: none}
"#,
    )
    .expect("fixture YAML")
}

fn validate(value: serde_yaml::Value) -> xenkeep_core::Result<()> {
    let config: Config = serde_yaml::from_value(value)
        .map_err(|_| xenkeep_core::Error::InvalidConfig("invalid YAML schema".into()))?;
    config.validate()
}

#[test]
fn minimal_external_stage_configuration_is_valid() {
    validate(example()).expect("valid local configuration");
}

#[test]
fn source_example_validates_with_explicit_test_addresses() {
    let mut value: serde_yaml::Value =
        serde_yaml::from_str(include_str!("../../../config.example.yaml")).expect("example YAML");
    value["dns"]["cidr"] = "192.0.2.0/24".into();
    value["dns"]["resolver"] = "192.0.2.10".into();
    value["infra"]["address"] = "192.0.2.10".into();
    value["keycloak"]["address"] = "192.0.2.11".into();
    value["observability"]["address"] = "192.0.2.12".into();
    value["dns"]["gateway"] = "192.0.2.1".into();
    let recipients: Vec<_> = (0..6)
        .map(|_| age::x25519::Identity::generate().to_public().to_string())
        .collect();
    value["secrets"]["recovery"]["age_recipients"] =
        serde_yaml::to_value(&recipients[..5]).expect("share recipients");
    value["secrets"]["recovery"]["root_token_age_recipient"] = recipients[5].clone().into();
    validate(value).expect("example with disposable test addresses");
}

#[test]
fn invalid_configuration_is_rejected_before_network_access() {
    for (path, replacement) in [
        (vec!["dns", "cidr"], serde_yaml::Value::from("192.0.2.0/99")),
        (
            vec!["profiles", "small", "vcpu"],
            serde_yaml::Value::from(0),
        ),
        (
            vec!["profiles", "small", "memory_gb"],
            serde_yaml::Value::from(0),
        ),
        (
            vec!["profiles", "small", "disk_gb"],
            serde_yaml::Value::from(u64::MAX),
        ),
        (
            vec!["infra", "host"],
            serde_yaml::Value::from("infra01;reboot"),
        ),
        (
            vec!["dns", "hosts_file"],
            serde_yaml::Value::from("/etc/../tmp/hosts"),
        ),
        (
            vec!["xo", "url"],
            serde_yaml::Value::from("https://user:password@xo.invalid"),
        ),
        (vec!["backup", "retain_count"], serde_yaml::Value::from(0)),
    ] {
        let mut value = example();
        let mut field = &mut value;
        for key in &path {
            field = &mut field[*key];
        }
        *field = replacement;
        assert!(validate(value).is_err(), "accepted invalid field {path:?}");
    }
}
#[test]
fn public_hosts_must_be_unique_supported_and_attached_to_management_hosts() {
    let mut collision = example();
    collision["keycloak"]["host"] = "idp01".into();
    collision["keycloak"]["address"] = "192.0.2.11".into();
    collision["keycloak"]["profile"] = "small".into();
    collision["keycloak"]["public_host"] = "idp01".into();
    assert!(matches!(
        validate(collision),
        Err(xenkeep_core::Error::InvalidConfig(message))
            if message == "public_host collides with a management host, VM name or other public_host"
    ));

    let mut infra = example();
    infra["infra"]["public_host"] = "x".into();
    assert!(matches!(
        validate(infra),
        Err(xenkeep_core::Error::InvalidConfig(message))
            if message == "public_host is supported only for keycloak and observability"
    ));

    let mut missing_host = example();
    missing_host["keycloak"]["public_host"] = "sso".into();
    assert!(matches!(
        validate(missing_host),
        Err(xenkeep_core::Error::InvalidConfig(message))
            if message == "public_host requires its management host"
    ));
}

#[test]
fn unknown_profile_and_duplicate_names_are_rejected() {
    let mut unknown = example();
    unknown["vms"][0]["profile"] = "missing".into();
    assert!(validate(unknown).is_err());
    let mut duplicate = example();
    let repeated = duplicate["vms"][0].clone();
    duplicate["vms"]
        .as_sequence_mut()
        .expect("VM list")
        .push(repeated);
    assert!(validate(duplicate).is_err());
}

#[test]
fn none_disables_a_workload_and_omission_enables_it() {
    let mut value = example();
    let enabled: Config = serde_yaml::from_value(value.clone()).expect("enabled config");
    assert!(enabled.vms[0].enabled.is_enabled());
    value["vms"][0]["enabled"] = "none".into();
    let disabled: Config = serde_yaml::from_value(value).expect("disabled config");
    disabled.validate().expect("disabled workloads are valid");
    assert!(!disabled.vms[0].enabled.is_enabled());
}
#[test]
fn invalid_stage_literal_is_rejected() {
    let mut value = example();
    value["stages"]["infra"] = "sometimes".into();
    assert!(validate(value).is_err());
}

#[test]
fn workload_reload_unit_is_a_validated_systemd_service_name() {
    for unit in ["../evil.service", "app"] {
        let mut value = example();
        value["vms"][0]["reload"] = unit.into();
        assert!(validate(value).is_err(), "accepted invalid service {unit}");
    }
    let mut valid = example();
    valid["vms"][0]["reload"] = "app@1.service".into();
    validate(valid).expect("valid instance service unit");
}

#[test]
fn secret_debug_does_not_expose_bytes() {
    let secret = SecretValue::new(b"sensitive-wrapping-token".to_vec());
    let diagnostic = format!("{secret:?}");
    assert!(diagnostic.contains("REDACTED"));
    assert!(!diagnostic.contains("sensitive-wrapping-token"));
}

#[test]
fn public_plan_contains_only_operation_and_public_identity() {
    let credential = SecretValue::new(b"sensitive-wrapping-token".to_vec());
    let plan = Plan {
        operation: Operation::CreateVm("app01".into()),
        actions: vec![PlannedAction::ReconcileVm {
            name: "app01".into(),
            existing_id: None,
        }],
        inventory: None,
        capability_evidence: None,
    };
    let serialized = serde_yaml::to_string(&plan).expect("public plan is serializable");
    assert!(serialized.contains("app01"));
    assert!(!serialized.contains("sensitive-wrapping-token"));
    assert!(!format!("{plan:?} {credential:?}").contains("sensitive-wrapping-token"));
}

#[test]
fn raft_requires_three_transit_members_with_infra_as_the_primary() {
    let mut value = example();
    value["secrets"]["host"] = "infra01".into();
    value["secrets"]["raft"]["members"] = serde_yaml::from_str(
        "[{host: infra01, address: 192.0.2.10}, {host: infra02, address: 192.0.2.11}]",
    )
    .expect("two raft members");
    assert!(validate(value.clone()).is_err());

    value["secrets"]["unseal"] = "manual".into();
    value["secrets"]["raft"]["members"] = serde_yaml::from_str(
        "[{host: infra01, address: 192.0.2.10}, {host: infra02, address: 192.0.2.11}, {host: infra03, address: 192.0.2.12}]",
    )
    .expect("three raft members");
    assert!(matches!(
        validate(value),
        Err(xenkeep_core::Error::InvalidConfig(message))
            if message == "three-node Raft requires secrets.unseal: transit"
    ));
}

#[test]
fn static_management_stages_require_a_gateway() {
    let mut value = example();
    value["stages"]["infra"] = "enabled".into();
    value["dns"]["gateway"] = serde_yaml::Value::Null;
    assert!(matches!(
        validate(value),
        Err(xenkeep_core::Error::InvalidConfig(message))
            if message == "dns.gateway is required for static management addresses"
    ));
}

#[test]
fn profile_rejects_the_old_cpus_key() {
    let mut value = example();
    value["profiles"]["small"]["cpus"] = 1.into();
    assert!(serde_yaml::from_value::<Config>(value).is_err());
}

#[test]
fn access_paths_accept_mount_prefixed_and_relative_paths() {
    let config: Config = serde_yaml::from_value(example()).expect("config fixture");
    for suffix in ["secret/xenkeep/xo/api", "xo/api"] {
        assert_eq!(
            xenkeep_core::access::path(&config, suffix).path,
            "xenkeep/xo/api"
        );
    }
}
