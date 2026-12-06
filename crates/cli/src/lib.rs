//! CLI parsing and transport construction; lifecycle sequencing belongs to core.

mod recovery;
use std::{
    collections::BTreeMap,
    io::{BufRead, IsTerminal, Read, Write},
    path::PathBuf,
    time::Duration,
};

use clap::{Parser, Subcommand};
use serde::Deserialize;
use xenkeep_core::{
    Config, Engine, Error, Operation, ResourceStatus, Result, SecretPath, SecretValue, Stage,
    backend::SecretBackend,
};

#[derive(Parser)]
#[command(name = "xenkeep", version, about = "Provision owned XCP-ng workloads")]
pub struct Cli {
    #[arg(short = 'c', long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    dry_run: bool,
    #[arg(short = 'v', global = true, action = clap::ArgAction::Count)]
    verbose: u8,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Version,
    Up,
    Provision {
        #[command(subcommand)]
        stage: ProvisionCommand,
        /// Confirm all five holders and the separate root-token holder received encrypted recovery output.
        #[arg(long, global = true)]
        acknowledge_custody: bool,
    },
    #[command(alias = "bao")]
    Secrets {
        #[command(subcommand)]
        command: SecretsCommand,
    },
    Backup {
        /// Confirm identity and credential writes are externally quiesced for the paired capture.
        #[arg(long)]
        confirm_quiescent: bool,
    },
    Restore {
        manifest: PathBuf,
        /// Stable deployment identity; obtain the configured target identity with backup --dry-run.
        #[arg(long)]
        target_deployment: String,
        #[arg(long)]
        confirm_empty_target: bool,
        #[command(flatten)]
        identity: SensitiveInput,
    },
    Vm {
        #[command(subcommand)]
        command: VmCommand,
    },
    Destroy {
        #[command(subcommand)]
        command: DestroyCommand,
    },
    Status,
    Kc {
        #[command(subcommand)]
        command: KcCommand,
    },
    ReconcileAccess,
    Ssh {
        name: String,
        #[arg(long, default_value = "operator")]
        role: String,
        #[arg(long, default_value = "ops")]
        principal: String,
    },
}

#[derive(Subcommand)]
enum VmCommand {
    Create {
        name: String,
    },
    /// Rotate the guest's durable SecretID after it verifies the replacement Agent login.
    Enroll {
        name: String,
    },
    List,
    Destroy {
        name: String,
        #[arg(long)]
        purge_secrets: bool,
    },
}

#[derive(Subcommand)]
enum DestroyCommand {
    Vm {
        name: String,
        #[arg(long)]
        purge_secrets: bool,
    },
}

#[derive(Subcommand)]
enum ProvisionCommand {
    Infra,
    Idp,
    Oidc,
}

#[derive(Subcommand)]
enum KcCommand {
    User {
        #[command(subcommand)]
        command: KcUserCommand,
    },
}

#[derive(Subcommand)]
enum KcUserCommand {
    Create {
        name: String,
        #[arg(short = 'g', long)]
        group: String,
    },
    List,
}

#[derive(clap::Args, Clone)]
struct SensitiveInput {
    /// Read the value from stdin, never command-line arguments.
    #[arg(long, conflicts_with = "fd")]
    stdin: bool,
    /// Read an already-open protected file descriptor.
    #[arg(long)]
    fd: Option<u32>,
}

#[derive(Subcommand)]
enum SecretsCommand {
    Status,
    Get {
        path: String,
        key: Option<String>,
    },
    Set {
        path: String,
        key: String,
        /// Observable in process argv and shell history; prefer --stdin or --fd.
        value: Option<String>,
        #[command(flatten)]
        input: SensitiveInput,
    },
    Unseal {
        #[command(flatten)]
        input: SensitiveInput,
    },
}

impl Command {
    fn operation(self) -> Operation {
        match self {
            Self::Up => Operation::Up,
            Self::Provision { stage, .. } => Operation::Provision(match stage {
                ProvisionCommand::Infra => Stage::Infra,
                ProvisionCommand::Idp => Stage::Idp,
                ProvisionCommand::Oidc => Stage::Oidc,
            }),
            Self::Vm {
                command: VmCommand::Enroll { name },
            } => Operation::EnrollVm(name),
            Self::Vm {
                command: VmCommand::Create { name },
            } => Operation::CreateVm(name),
            Self::Vm {
                command:
                    VmCommand::Destroy {
                        name,
                        purge_secrets,
                    },
            }
            | Self::Destroy {
                command:
                    DestroyCommand::Vm {
                        name,
                        purge_secrets,
                    },
            } => Operation::DestroyVm {
                name,
                purge_secrets,
            },
            Self::Status => Operation::Status,
            Self::Version
            | Self::Secrets { .. }
            | Self::Backup { .. }
            | Self::Restore { .. }
            | Self::Kc { .. }
            | Self::ReconcileAccess
            | Self::Ssh { .. }
            | Self::Vm {
                command: VmCommand::List,
            } => {
                unreachable!("handled before VM adapter construction")
            }
        }
    }
}

/// Account shared with post-bootstrap credential custody. No URL credentials are accepted.
pub fn credential_account(address: &str, realm: &str) -> Result<String> {
    let url = url::Url::parse(address)
        .map_err(|_| Error::InvalidConfig("invalid credential backend address".into()))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || realm.is_empty()
        || realm.contains('|')
    {
        return Err(Error::InvalidConfig(
            "credential identity requires a canonical HTTPS backend origin and realm".into(),
        ));
    }
    Ok(format!("{}|{realm}", url.as_str().trim_end_matches('/')))
}

fn credential_error() -> Error {
    Error::Transport("OS credential store unavailable; unlock macOS Keychain or start Linux Secret Service and retry; plaintext fallback is disabled".into())
}

fn stored_password(account: &str) -> Result<Option<String>> {
    let entry = keyring::Entry::new("xenkeep", account).map_err(|_| credential_error())?;
    match entry.get_password() {
        Ok(password) => Ok(Some(password)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(credential_error()),
    }
}

fn nonempty_token(token: String) -> Result<SecretValue> {
    if token.trim().is_empty() {
        return Err(Error::Forbidden("credential is empty".into()));
    }
    Ok(SecretValue::new(token.into_bytes()))
}

#[derive(Deserialize)]
struct VersionLock {
    status: String,
    components: BTreeMap<String, LockedComponent>,
}

#[derive(Deserialize)]
struct LockedComponent {
    version: String,
}

fn print_versions(config: Option<&Config>) -> Result<()> {
    let lock: VersionLock = serde_yaml::from_str(include_str!("../../../versions.lock.yaml"))
        .map_err(|_| Error::InvalidConfig("embedded versions lock is invalid".into()))?;
    println!("xenkeep {}", env!("CARGO_PKG_VERSION"));
    println!("artifact lock: {}", lock.status);
    for (name, component) in lock.components {
        match config.and_then(|config| config.versions.get(&name)) {
            Some(version) => println!("{name}: configured {version}; pinned {}", component.version),
            None => println!("{name}: {} (pinned)", component.version),
        }
    }
    if let Some(config) = config {
        for (name, version) in &config.versions {
            println!("configured {name}: {version}");
        }
    }
    Ok(())
}

/// Parse the process arguments and execute one operation.
pub async fn run() -> Result<()> {
    execute(Cli::parse()).await
}

/// The executable preserves a system SSH child's exit code; library callers retain Result<()>.
pub async fn run_exit_code() -> Result<u8> {
    let cli = Cli::parse();
    if let Command::Ssh {
        name,
        role,
        principal,
    } = &cli.command
    {
        let config = Config::load(
            cli.config
                .as_deref()
                .unwrap_or_else(|| std::path::Path::new("config.yaml")),
        )?;
        return execute_ssh(&config, name, role, principal, cli.dry_run).await;
    }
    execute(cli).await?;
    Ok(0)
}

pub async fn execute(cli: Cli) -> Result<()> {
    if matches!(cli.command, Command::Version) {
        let path = cli
            .config
            .as_deref()
            .unwrap_or_else(|| std::path::Path::new("config.yaml"));
        let config = if cli.config.is_none() && !path.exists() {
            None
        } else {
            Some(Config::load(path)?)
        };
        return print_versions(config.as_ref());
    }
    let path = cli
        .config
        .as_deref()
        .unwrap_or_else(|| std::path::Path::new("config.yaml"));
    let config = Config::load(path)?;
    if let Command::Backup { confirm_quiescent } = &cli.command {
        return recovery::backup(&config, cli.dry_run, *confirm_quiescent).await;
    }
    if let Command::Restore {
        manifest,
        target_deployment,
        confirm_empty_target,
        identity,
    } = &cli.command
    {
        return recovery::restore(
            &config,
            manifest,
            target_deployment,
            *confirm_empty_target,
            sensitive_input(identity.clone(), None)?,
            cli.dry_run,
        )
        .await;
    }
    if let Command::Secrets { command } = cli.command {
        let require_auth = matches!(
            command,
            SecretsCommand::Get { .. } | SecretsCommand::Set { .. }
        );
        let backend = secrets_client(&config, require_auth, false).await?;
        return execute_secrets(&config, &backend, command, cli.dry_run).await;
    }
    if let Command::Ssh {
        name,
        role,
        principal,
    } = &cli.command
    {
        let code = execute_ssh(&config, name, role, principal, cli.dry_run).await?;
        return if code == 0 {
            Ok(())
        } else {
            Err(Error::Conflict(format!("SSH exited with status {code}")))
        };
    }
    if let Command::Kc { command } = cli.command {
        let backend = secrets_client(&config, true, false).await?;
        let identity = identity_client(&config, &backend, false).await?;
        use xenkeep_core::backend::IdentityBackend;
        return match command {
            KcCommand::User {
                command: KcUserCommand::List,
            } => {
                let users = identity
                    .authoritative_memberships(&config.keycloak.realm)
                    .await?;
                for user in users {
                    println!("{}\t{}", user.username, user.groups.join(","));
                }
                Ok(())
            }
            KcCommand::User {
                command: KcUserCommand::Create { name, group },
            } => {
                if cli.dry_run {
                    if !config.keycloak.groups.contains(&group) {
                        return Err(Error::InvalidConfig(
                            "unknown configured Keycloak group".into(),
                        ));
                    }
                    println!(
                        "would reconcile Keycloak user {name}; initial password custody and creation deferred"
                    );
                    return Ok(());
                }
                let user =
                    xenkeep_core::access::user(&config, &backend, &identity, &name, &group).await?;
                xenkeep_core::access::reconcile_realm(&config, &backend, &identity, vec![user])
                    .await
            }
        };
    }
    if matches!(cli.command, Command::ReconcileAccess) {
        let backend = access_reconciliation_client(&config).await?;
        let identity = identity_client(&config, &backend, false).await?;
        if cli.dry_run {
            use xenkeep_core::backend::IdentityBackend;
            identity
                .authoritative_memberships(&config.keycloak.realm)
                .await?;
            backend.human_tokens().await?;
            println!("read-only access preflight; no entitlement/session/token mutation");
            return Ok(());
        }
        let xo_token = xenkeep_core::access::credential(
            &backend,
            &secret_path(&config, &config.xo.token_path)?,
            "token",
        )
        .await?
        .ok_or_else(|| Error::Forbidden("XO credential missing from backend KV".into()))?;
        let xo = xenkeep_xo::Client::new(
            &config.xo.url,
            xo_token,
            Duration::from_secs(30),
            config.tls.ca_bundle.as_deref(),
        )?;
        return xenkeep_core::access::reconcile_access(
            &config,
            &backend,
            &identity,
            &xo,
            &grafana_client(&config, &backend).await?,
        )
        .await;
    }
    if matches!(
        &cli.command,
        Command::Vm {
            command: VmCommand::List
        }
    ) {
        return list_vms(&config).await;
    }
    let acknowledged = matches!(
        &cli.command,
        Command::Provision {
            acknowledge_custody: true,
            ..
        }
    );
    let operation = cli.command.operation();
    let bootstrap_intent = matches!(
        operation,
        Operation::Provision(Stage::Infra) | Operation::Up
    );
    let token = xo_token_with_backend(&config, bootstrap_intent).await?;
    let vm = xenkeep_xo::Client::new(
        &config.xo.url,
        token,
        Duration::from_secs(30),
        config.tls.ca_bundle.as_deref(),
    )?;
    let dns = xenkeep_core::dns::SshDnsBackend::new(&config)?;
    let lifecycle = xenkeep_core::engine::VmDnsEngine::new(config.clone(), vm, dns)?;
    if cli.verbose > 0 {
        eprintln!("performing authenticated read-only preflight");
    }
    let infra_only = matches!(operation, Operation::Provision(Stage::Infra));
    if infra_only || matches!(operation, Operation::Up) {
        let mut plan = lifecycle.plan(Operation::Provision(Stage::Infra)).await?;
        if matches!(operation, Operation::Up) {
            plan.operation = Operation::Up;
            plan.actions.extend([
                xenkeep_core::PlannedAction::ReconcileStage(Stage::Idp),
                xenkeep_core::PlannedAction::ReconcileStage(Stage::Oidc),
            ]);
            plan.actions.extend(
                config
                    .vms
                    .iter()
                    .filter(|vm| vm.enabled.is_enabled())
                    .map(|vm| xenkeep_core::PlannedAction::ReconcileVm {
                        name: vm.name.clone(),
                        existing_id: None,
                    }),
            );
        }
        if cli.dry_run {
            return print_plan(&plan);
        }
        let infra_plan = if infra_only {
            plan
        } else {
            lifecycle.plan(Operation::Provision(Stage::Infra)).await?
        };
        print_report(&lifecycle.apply(infra_plan).await?)?;
        if !config.secrets.host.is_empty() && config.stages.infra.is_enabled() {
            use xenkeep_core::engine::SecretInfrastructure;
            xenkeep_core::infra::SshOpenBaoInfrastructure::new(String::new())
                .reconcile(&config)
                .await?;
            bootstrap_managed(&config, acknowledged).await?;
        } else {
            let status = secrets_client(&config, false, false)
                .await?
                .seal_status()
                .await?;
            if !status.initialized || status.sealed {
                return Err(Error::Sealed(
                    "external backend must be initialized and unsealed; it was not reconfigured"
                        .into(),
                ));
            }
        }
        if infra_only {
            return Ok(());
        }
    }
    let backend = secrets_client(&config, !matches!(operation, Operation::Status), false).await?;
    let public_ca = if cli.dry_run
        || matches!(
            operation,
            Operation::Status | Operation::DestroyVm { .. } | Operation::EnrollVm(_)
        ) {
        String::new()
    } else {
        backend.ssh_ca_public_key().await?
    };
    let infrastructure = xenkeep_core::infra::SshOpenBaoInfrastructure::new(public_ca);
    if matches!(operation, Operation::Provision(Stage::Idp) | Operation::Up)
        && !cli.dry_run
        && config.stages.idp.is_enabled()
    {
        xenkeep_core::infra::identity_install_preflight(&config)?;
        prepare_identity_credentials(&config, &backend).await?;
    }
    let engine = xenkeep_core::engine::SecretsEngine::new(lifecycle, backend, infrastructure);
    if matches!(operation, Operation::Provision(Stage::Idp) | Operation::Up) {
        let plan = engine.plan(Operation::Provision(Stage::Idp)).await?;
        if cli.dry_run {
            return print_plan(&plan);
        }
        print_report(&engine.apply(plan).await?)?;
        if matches!(operation, Operation::Provision(Stage::Idp)) {
            return Ok(());
        }
    }
    if matches!(operation, Operation::Provision(Stage::Oidc))
        || (matches!(operation, Operation::Up) && config.stages.oidc.is_enabled())
    {
        let backend = secrets_client(&config, true, false).await?;
        execute_oidc(&config, &backend, cli.dry_run).await?;
        if matches!(operation, Operation::Provision(Stage::Oidc)) {
            return Ok(());
        }
    }
    if matches!(operation, Operation::Up) {
        for workload in config.vms.iter().filter(|vm| vm.enabled.is_enabled()) {
            print_report(
                &engine
                    .apply(
                        engine
                            .plan(Operation::CreateVm(workload.name.clone()))
                            .await?,
                    )
                    .await?,
            )?;
        }
        return Ok(());
    }
    let plan = engine.plan(operation).await?;
    if cli.dry_run {
        return print_plan(&plan);
    }
    let mut report = engine.apply(plan).await?;
    if matches!(report.operation, Operation::Status) {
        let backend = secrets_client(&config, true, false).await.ok();
        if backend.is_none() {
            eprintln!(
                "operator credential unavailable; credential-backed status rows are degraded"
            );
        }
        aggregate_identity_status(&config, backend.as_ref(), &mut report).await;
    }
    print_report(&report)
}

async fn list_vms(config: &Config) -> Result<()> {
    use xenkeep_core::{VmPowerState, backend::VmBackend};

    let (xo, deployment) = recovery::deployment(config, false).await?;
    let mut vms = xo.list_owned(&deployment).await?;
    vms.sort_by(|left, right| left.name.cmp(&right.name));
    let mut listing = Vec::with_capacity(vms.len());
    for vm in vms {
        let addresses = if vm.power_state == VmPowerState::Running {
            xo.guest_addresses(&vm.id)
                .await?
                .into_iter()
                .map(|address| address.address.to_string())
                .collect()
        } else {
            Vec::new()
        };
        listing.push(serde_json::json!({
            "name": vm.name,
            "id": vm.id.0,
            "power_state": vm.power_state,
            "addresses": addresses,
        }));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&listing)
            .map_err(|_| Error::Transport("cannot encode VM listing".into()))?
    );
    Ok(())
}

fn print_plan(plan: &xenkeep_core::Plan) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(plan)
            .map_err(|_| Error::Transport("cannot encode plan".into()))?
    );
    println!(
        "dry-run: no mutations or guest commands; future guest IP and DNS readiness are deferred until apply"
    );
    Ok(())
}

fn print_report(report: &xenkeep_core::Report) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(report)
            .map_err(|_| Error::Transport("cannot encode report".into()))?
    );
    if report.resources.iter().any(|resource| {
        matches!(
            resource.status,
            ResourceStatus::Degraded | ResourceStatus::Pending
        )
    }) {
        return Err(Error::Conflict(
            "required resources are not ready; inspect the report and retry reconciliation".into(),
        ));
    }
    Ok(())
}

fn secret_path(config: &Config, path: &str) -> Result<SecretPath> {
    let path = path.trim_matches('/');
    if path.is_empty()
        || path.split('/').any(|part| {
            part.is_empty()
                || part == "."
                || part == ".."
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
    {
        return Err(Error::InvalidConfig(
            "secret path must contain safe nonempty segments".into(),
        ));
    }
    Ok(xenkeep_core::access::path(config, path))
}

fn input_error() -> Error {
    Error::Transport("cannot read protected input".into())
}

struct EchoGuard {
    tty: std::fs::File,
}
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if let Ok(tty) = self.tty.try_clone() {
            let _ = std::process::Command::new("stty")
                .arg("echo")
                .stdin(tty)
                .status();
        }
    }
}

fn sensitive_input(input: SensitiveInput, positional: Option<String>) -> Result<SecretValue> {
    if let Some(value) = positional {
        if input.stdin || input.fd.is_some() {
            return Err(Error::InvalidConfig(
                "positional secret cannot be combined with --stdin or --fd".into(),
            ));
        }
        return Ok(SecretValue::new(value.into_bytes()));
    }
    let mut bytes = Vec::new();
    if let Some(fd) = input.fd {
        if fd < 3 {
            return Err(Error::InvalidConfig(
                "protected --fd must be at least 3; use --stdin for fd 0".into(),
            ));
        }
        std::fs::File::open(format!("/dev/fd/{fd}"))
            .map_err(|_| input_error())?
            .take(1_048_577)
            .read_to_end(&mut bytes)
            .map_err(|_| input_error())?;
    } else if input.stdin {
        if std::io::stdin().is_terminal() {
            return Err(Error::Forbidden("--stdin requires a pipe or redirected protected input; omit it for a hidden prompt".into()));
        }
        std::io::stdin()
            .take(1_048_577)
            .read_to_end(&mut bytes)
            .map_err(|_| input_error())?;
    } else {
        let mut tty = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|_| input_error())?;
        tty.write_all(b"Secret (hidden): ")
            .map_err(|_| input_error())?;
        let guard = EchoGuard {
            tty: tty.try_clone().map_err(|_| input_error())?,
        };
        let status = std::process::Command::new("stty")
            .arg("-echo")
            .stdin(tty.try_clone().map_err(|_| input_error())?)
            .status()
            .map_err(|_| input_error())?;
        if !status.success() {
            return Err(input_error());
        }
        std::io::BufReader::new(Read::by_ref(&mut tty).take(1_048_577))
            .read_until(b'\n', &mut bytes)
            .map_err(|_| input_error())?;
        tty.write_all(b"\n").map_err(|_| input_error())?;
        drop(guard);
    }
    if bytes.len() > 1_048_576 {
        return Err(Error::InvalidConfig("secret input exceeds 1 MiB".into()));
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.is_empty() {
        return Err(Error::InvalidConfig("secret input is empty".into()));
    }
    Ok(SecretValue::new(bytes))
}

async fn execute_secrets<S: SecretBackend>(
    config: &Config,
    backend: &S,
    command: SecretsCommand,
    dry_run: bool,
) -> Result<()> {
    match command {
        SecretsCommand::Status => print_seal_status(backend.seal_status().await?),
        SecretsCommand::Unseal { input } => {
            if dry_run {
                backend.seal_status().await?;
                println!("dry-run: unseal share not read or submitted");
                return Ok(());
            }
            let status = backend.unseal(&sensitive_input(input, None)?).await?;
            print_seal_status(status)?;
            if status.sealed {
                return Err(Error::Sealed(
                    "partial unseal quorum; another holder must submit their share".into(),
                ));
            }
            Ok(())
        }
        SecretsCommand::Get { path, key } => {
            let path = secret_path(config, &path)?;
            let entry = backend
                .kv_read(&path)
                .await?
                .ok_or_else(|| Error::Conflict("secret path is absent".into()))?;
            if dry_run {
                println!(
                    "dry-run: secret exists at version {}; values withheld",
                    entry.version
                );
                return Ok(());
            }
            let stdout = std::io::stdout();
            let mut out = stdout.lock();
            if let Some(key) = key {
                let value = entry
                    .fields
                    .get(&key)
                    .ok_or_else(|| Error::Conflict("secret field is absent".into()))?;
                out.write_all(value.expose_at_transport_boundary())
                    .map_err(|_| input_error())?;
                out.write_all(b"\n").map_err(|_| input_error())?;
            } else {
                let fields: BTreeMap<_, _> = entry
                    .fields
                    .iter()
                    .map(|(key, value)| {
                        let value = std::str::from_utf8(value.expose_at_transport_boundary())
                            .map_err(|_| {
                                Error::InvalidConfig(
                                    "secret is not UTF-8; request a single key for raw output"
                                        .into(),
                                )
                            })?;
                        Ok((key, value))
                    })
                    .collect::<Result<_>>()?;
                serde_json::to_writer_pretty(&mut out, &fields).map_err(|_| input_error())?;
                out.write_all(b"\n").map_err(|_| input_error())?;
            }
            Ok(())
        }
        SecretsCommand::Set {
            path,
            key,
            value,
            input,
        } => {
            if value.is_some() {
                eprintln!(
                    "warning: positional secret is observable in argv and shell history; prefer --stdin or --fd"
                );
            }
            let path = secret_path(config, &path)?;
            if key.is_empty() || key.chars().any(char::is_control) {
                return Err(Error::InvalidConfig("invalid secret field name".into()));
            }
            let current = backend.kv_read(&path).await?;
            let version = current.as_ref().map_or(0, |entry| entry.version);
            if dry_run {
                println!(
                    "dry-run: CAS patch at version {version}; secret input not read and no write performed"
                );
                return Ok(());
            }
            let fields = BTreeMap::from([(key, sensitive_input(input, value)?)]);
            let version = backend.kv_patch(&path, version, &fields).await?;
            println!("secret updated at version {version}");
            Ok(())
        }
    }
}

fn print_seal_status(status: xenkeep_core::SealStatus) -> Result<()> {
    println!(
        "initialized: {}; sealed: {}; progress: {}/{}",
        status.initialized, status.sealed, status.progress, status.threshold
    );
    Ok(())
}

async fn secrets_client(
    config: &Config,
    require_auth: bool,
    bootstrap_intent: bool,
) -> Result<xenkeep_secrets::VaultClient> {
    let account = credential_account(&config.secrets.addr, &config.keycloak.realm)?;
    let stored = stored_password(&account)?;
    let token = if let Some(token) = &stored {
        SecretValue::new(token.as_bytes().to_vec())
    } else {
        if !bootstrap_intent && require_auth {
            return Err(Error::Forbidden("scoped operator credential is missing; bootstrap-token environment fallback is disabled outside explicit provision infra".into()));
        }
        let token = bootstrap_intent
            .then(|| {
                std::env::var("BAO_TOKEN")
                    .ok()
                    .or_else(|| std::env::var("VAULT_TOKEN").ok())
            })
            .flatten();
        let address = bootstrap_intent
            .then(|| {
                std::env::var("BAO_ADDR")
                    .ok()
                    .or_else(|| std::env::var("VAULT_ADDR").ok())
            })
            .flatten();
        if let Some(address) = address
            && credential_account(&address, &config.keycloak.realm)? != account
        {
            return Err(Error::InvalidConfig(
                "bootstrap token address does not match configured backend".into(),
            ));
        }
        match token {
            Some(token) => nonempty_token(token)?,
            None if !require_auth => SecretValue::new(Vec::new()),
            None => return Err(Error::Forbidden("backend credential missing; complete bootstrap and store the scoped provisioning token in the OS credential store".into())),
        }
    };
    let ca = xenkeep_core::infra::SshOpenBaoInfrastructure::tls_ca_bundle(config)?;
    let mut client = xenkeep_secrets::VaultClient::new(
        &config.secrets.addr,
        token,
        ca.as_deref(),
        &config.secrets.kv_mount,
        &config.secrets.kv_prefix,
    )?;
    if require_auth && stored.is_some() {
        let renewed = client.renew_self().await?;
        xenkeep_secrets::store_operator_token(
            &config.secrets.addr,
            &config.keycloak.realm,
            &renewed,
        )?;
        client = xenkeep_secrets::VaultClient::new(
            &config.secrets.addr,
            renewed,
            ca.as_deref(),
            &config.secrets.kv_mount,
            &config.secrets.kv_prefix,
        )?;
    }
    Ok(client)
}

fn agent_backend(config: &Config) -> Result<Option<xenkeep_secrets::VaultClient>> {
    use std::os::unix::fs::MetadataExt;
    let path = std::path::Path::new("/run/xenkeep/token");
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Forbidden("Agent token file unavailable".into())),
    };
    if !metadata.file_type().is_file() || metadata.uid() != 0 || metadata.mode() & 0o7777 != 0o600 {
        return Err(Error::Forbidden(
            "Agent token file must be a root-owned mode-0600 regular file".into(),
        ));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| Error::Forbidden("Agent token file unavailable".into()))?
        .take(65_537)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Forbidden("Agent token file unavailable".into()))?;
    if bytes.len() > 65_536 {
        return Err(Error::Forbidden(
            "Agent token file exceeds its size bound".into(),
        ));
    }
    let token = std::str::from_utf8(&bytes)
        .map_err(|_| Error::Forbidden("Agent token file encoding is invalid".into()))?
        .trim();
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(Error::Forbidden(
            "Agent token file is empty or malformed".into(),
        ));
    }
    let ca = xenkeep_core::infra::SshOpenBaoInfrastructure::tls_ca_bundle(config)?;
    Ok(Some(xenkeep_secrets::VaultClient::new(
        &config.secrets.addr,
        SecretValue::new(token.as_bytes().to_vec()),
        ca.as_deref(),
        &config.secrets.kv_mount,
        &config.secrets.kv_prefix,
    )?))
}

async fn access_reconciliation_client(config: &Config) -> Result<xenkeep_secrets::VaultClient> {
    if let Some(client) = agent_backend(config)? {
        return Ok(client);
    }
    secrets_client(config, true, false).await
}
async fn xo_token_with_backend(config: &Config, bootstrap_intent: bool) -> Result<SecretValue> {
    let account = credential_account(&config.secrets.addr, &config.keycloak.realm)?;
    if stored_password(&account)?.is_some() {
        let entry = secrets_client(config, true, false)
            .await?
            .kv_read(&secret_path(config, &config.xo.token_path)?)
            .await?
            .ok_or_else(|| {
                Error::Forbidden(
                    "migrated XO credential path is absent; environment fallback is disabled"
                        .into(),
                )
            })?;
        return entry
            .fields
            .into_iter()
            .find_map(|(key, value)| (key == "token").then_some(value))
            .ok_or_else(|| {
                Error::Forbidden(
                    "migrated XO token field is absent; environment fallback is disabled".into(),
                )
            });
    }
    if !bootstrap_intent {
        return Err(Error::Forbidden("scoped operator credential is missing; workload operations do not fall back to bootstrap environment tokens; run provision infra to complete or recover custody".into()));
    }
    nonempty_token(std::env::var("XOA_TOKEN").map_err(|_| {
        Error::Forbidden(
            "initial XO credential missing; supply XOA_TOKEN only before migration".into(),
        )
    })?)
}

async fn bootstrap_managed(config: &Config, acknowledged: bool) -> Result<()> {
    let backend = secrets_client(config, false, true).await?;
    let status = backend.seal_status().await?;
    if !status.initialized {
        let recovery = &config.secrets.recovery;
        let output = recovery.output.as_ref().ok_or_else(|| {
            Error::InvalidConfig("encrypted recovery output destination is required".into())
        })?;
        if output.exists() {
            return Err(Error::Conflict("recovery output already exists; inspect initialization status and recover, never overwrite".into()));
        }
        let recovery_seal = config.secrets.unseal == xenkeep_core::config::UnsealMode::Transit;
        let root_recipient = recovery
            .root_token_age_recipient
            .as_deref()
            .ok_or_else(|| {
                Error::InvalidConfig("separate root-token age recipient required".into())
            })?;
        let material = backend
            .bootstrap(&xenkeep_core::BootstrapRequest { recovery_seal })
            .await?;
        xenkeep_secrets::persist_bootstrap_output(
            &material,
            &recovery.age_recipients,
            root_recipient,
            if recovery_seal { "transit" } else { "shamir" },
            output,
        )?;
        if recovery_seal {
            return Err(Error::Forbidden("age-encrypted recovery output persisted; distribute share i to holder i and the root token to its holder, then rerun provision --acknowledge-custody infra with BAO_TOKEN set to the decrypted root token".into()));
        }
        return Err(Error::Sealed("encrypted recovery output persisted; distribute it to the five holders and separate root-token holder, acknowledge custody on the next provision infra run, and submit the human unseal quorum".into()));
    }
    let account = credential_account(&config.secrets.addr, &config.keycloak.realm)?;
    let migrated = stored_password(&account)?.is_some();
    if !migrated
        && !config
            .secrets
            .recovery
            .output
            .as_ref()
            .is_some_and(|path| path.is_file())
    {
        return Err(Error::AmbiguousOutcome("backend is initialized but encrypted recovery output is unavailable; recover custody with the designated holders and never replay initialization".into()));
    }
    if status.sealed {
        return Err(Error::Sealed("manual recovery-holder unseal quorum is required; secrets unseal reads a protected share without storing it".into()));
    }
    if migrated {
        let backend = secrets_client(config, true, true).await?;
        xenkeep_secrets::bootstrap_resources(&backend).await?;
        backend.enable_file_audit().await?;
        xenkeep_secrets::finish_operator_migration(&backend).await?;
        return verify_managed_cluster(config, &backend).await;
    }
    if !acknowledged {
        return Err(Error::Forbidden("recovery custody must be explicitly acknowledged with provision --acknowledge-custody infra before root migration".into()));
    }
    let backend = secrets_client(config, true, true).await?;
    xenkeep_secrets::bootstrap_resources(&backend).await?;
    backend.enable_file_audit().await?;
    let path = secret_path(config, &config.xo.token_path)?;
    let current = backend.kv_read(&path).await?;
    let token = nonempty_token(std::env::var("XOA_TOKEN").map_err(|_| {
        Error::Forbidden(
            "initial XO token required until verified backend transfer completes".into(),
        )
    })?)?;
    let fields = BTreeMap::from([("token".into(), token)]);
    backend
        .kv_patch(
            &path,
            current.as_ref().map_or(0, |entry| entry.version),
            &fields,
        )
        .await?;
    let readback = backend.kv_read(&path).await?.ok_or_else(|| {
        Error::Conflict("XO credential transfer read-back failed; root retained".into())
    })?;
    if readback
        .fields
        .get("token")
        .map(SecretValue::expose_at_transport_boundary)
        != fields
            .get("token")
            .map(SecretValue::expose_at_transport_boundary)
    {
        return Err(Error::Conflict(
            "XO credential transfer differs; root retained".into(),
        ));
    }
    let backend = xenkeep_secrets::migrate_operator_token(
        &backend,
        &config.secrets.addr,
        &config.keycloak.realm,
        &path,
    )
    .await?;
    verify_managed_cluster(config, &backend).await?;
    println!(
        "bootstrap custody and scoped operator migration completed; bootstrap environment credentials are no longer consulted"
    );
    Ok(())
}

async fn verify_managed_cluster(
    config: &Config,
    backend: &xenkeep_secrets::VaultClient,
) -> Result<()> {
    if config.secrets.unseal == xenkeep_core::config::UnsealMode::Transit {
        let transit = config.secrets.transit.as_ref().ok_or_else(|| {
            Error::Conflict("independent Transit recovery service is not configured".into())
        })?;
        recovery::transit_client(config)?
            .verify_transit(&transit.mount, &transit.key, &backend.cluster_id().await?)
            .await?;
    }
    if !config.secrets.raft.members.is_empty() {
        tokio::time::timeout(Duration::from_secs(180), async {
            loop {
                if backend.raft_status().await?.require_three_voter_ha().is_ok() {
                    return Ok::<(), Error>(());
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        })
        .await
        .map_err(|_| Error::Conflict("three-voter Raft HA not formed; joined nodes must auto-unseal via Transit — rerun provision infra".into()))??;
    }
    Ok(())
}

async fn prepare_identity_credentials<S: SecretBackend>(
    config: &Config,
    backend: &S,
) -> Result<()> {
    use xenkeep_core::access::{credential, ensure_secret, path, store};
    let has_service_account = credential(
        backend,
        &path(config, "keycloak/clients/xenkeep-provisioner"),
        "client_secret",
    )
    .await?
    .is_some();
    for (suffix, username) in [
        ("keycloak/admin", "bootstrap-admin"),
        ("grafana/admin", "breakglass"),
    ] {
        let location = path(config, suffix);
        if suffix == "keycloak/admin" && has_service_account {
            continue;
        }
        ensure_secret(backend, &location, "password").await?;
        if credential(backend, &location, "username").await?.is_none() {
            store(
                backend,
                &location,
                "username",
                SecretValue::new(username.as_bytes().to_vec()),
            )
            .await?;
        }
    }
    ensure_secret(backend, &path(config, "keycloak/db"), "password").await?;
    Ok(())
}

async fn identity_client<S: SecretBackend>(
    config: &Config,
    backend: &S,
    bootstrap: bool,
) -> Result<xenkeep_kc::Client> {
    use xenkeep_core::access::{credential, path};
    let client_id = "xenkeep-provisioner";
    let auth = if let Some(client_secret) = credential(
        backend,
        &path(config, &format!("keycloak/clients/{client_id}")),
        "client_secret",
    )
    .await?
    {
        xenkeep_kc::AdminAuth::ServiceAccount {
            client_id: client_id.into(),
            client_secret,
        }
    } else if bootstrap {
        let location = path(config, "keycloak/admin");
        let password = credential(backend, &location, "password")
            .await?
            .ok_or_else(|| {
                Error::Forbidden(
                    "Keycloak bootstrap credential not in KV; provision idp first".into(),
                )
            })?;
        let username = credential(backend, &location, "username")
            .await?
            .ok_or_else(|| Error::Forbidden("Keycloak bootstrap username not in KV".into()))?;
        let username = std::str::from_utf8(username.expose_at_transport_boundary())
            .map_err(|_| Error::InvalidConfig("invalid Keycloak bootstrap identity".into()))?
            .to_owned();
        xenkeep_kc::AdminAuth::Bootstrap { username, password }
    } else {
        return Err(Error::Forbidden("realm-scoped Keycloak service credential is missing; complete provision oidc bootstrap".into()));
    };
    let ca = xenkeep_core::infra::SshOpenBaoInfrastructure::tls_ca_bundle(config)?;
    xenkeep_kc::Client::new(
        &format!("https://{}", xenkeep_core::access::keycloak_fqdn(config)),
        &config.keycloak.realm,
        auth,
        ca.as_deref(),
    )
}

async fn grafana_client<S: SecretBackend>(
    config: &Config,
    backend: &S,
) -> Result<xenkeep_kc::grafana::Client> {
    use xenkeep_core::access::{credential, path};
    let location = path(config, "grafana/admin");
    let username = credential(backend, &location, "username")
        .await?
        .ok_or_else(|| Error::Forbidden("Grafana break-glass username not in KV".into()))?;
    let username = std::str::from_utf8(username.expose_at_transport_boundary())
        .map_err(|_| Error::InvalidConfig("invalid Grafana break-glass identity".into()))?
        .to_owned();
    let password = credential(backend, &location, "password")
        .await?
        .ok_or_else(|| Error::Forbidden("Grafana break-glass credential not in KV".into()))?;
    let ca = xenkeep_core::infra::SshOpenBaoInfrastructure::tls_ca_bundle(config)?;
    xenkeep_kc::grafana::Client::new(
        &format!("https://{}", xenkeep_core::access::grafana_fqdn(config)),
        username,
        password,
        ca.as_deref(),
    )
}

async fn execute_oidc(
    config: &Config,
    backend: &xenkeep_secrets::VaultClient,
    dry_run: bool,
) -> Result<()> {
    use xenkeep_core::access;
    if !config.stages.oidc.is_enabled() {
        return Err(Error::UnsupportedCapability(
            "oidc stage is disabled (stages.oidc: none)".into(),
        ));
    }
    let identity = identity_client(config, backend, true).await?;
    if !identity.discovery_ready().await? {
        return Err(Error::Conflict("Keycloak discovery is not ready".into()));
    }
    if dry_run {
        println!(
            "read-only OIDC preflight; realm/client/user/password/group-alias writes deferred"
        );
        return Ok(());
    }
    xenkeep_secrets::bootstrap_resources(backend).await?;
    let mut users = Vec::new();
    for (username, group) in [
        ("infraadmin", "infra-admins"),
        ("operator", "infra-operators"),
    ] {
        users.push(access::user(config, backend, &identity, username, group).await?);
    }
    access::reconcile_realm(config, backend, &identity, users).await?;
    let client_secret = access::credential(
        backend,
        &access::path(config, "keycloak/clients/openbao"),
        "client_secret",
    )
    .await?
    .ok_or_else(|| {
        Error::AmbiguousOutcome("OpenBao OIDC client secret missing after reconciliation".into())
    })?;
    let redirects = access::clients(config)?
        .into_iter()
        .find(|client| client.client_id == "openbao")
        .ok_or_else(|| Error::InvalidConfig("OpenBao OIDC client missing".into()))?
        .redirect_uris;
    let ca_pem = xenkeep_core::infra::SshOpenBaoInfrastructure::tls_ca_bundle(config)?
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| Error::InvalidConfig("invalid OIDC CA encoding".into()))?
        .unwrap_or_default();
    backend
        .configure_oidc(&xenkeep_core::HumanOidcConfig {
            issuer: access::issuer(config),
            client_secret,
            ca_pem,
            redirect_uris: redirects,
            groups: access::GROUP_POLICIES
                .iter()
                .map(|(group, policy)| (group.to_string(), policy.to_string()))
                .collect(),
        })
        .await?;
    let client_secret = access::credential(
        backend,
        &access::path(config, "keycloak/clients/xen-orchestra"),
        "client_secret",
    )
    .await?
    .ok_or_else(|| {
        Error::AmbiguousOutcome("XO OIDC client secret missing after reconciliation".into())
    })?;
    let xo = xenkeep_xo::Client::new(
        &config.xo.url,
        xo_token_with_backend(config, false).await?,
        Duration::from_secs(30),
        config.tls.ca_bundle.as_deref(),
    )?;
    xo.configure_oidc(&access::issuer(config), &client_secret)
        .await?;
    let steady_state = identity_client(config, backend, false).await?;
    access::reconcile_access(
        config,
        backend,
        &steady_state,
        &xo,
        &grafana_client(config, backend).await?,
    )
    .await?;
    complete_keycloak_bootstrap(config, backend).await
}
async fn complete_keycloak_bootstrap(
    config: &Config,
    backend: &xenkeep_secrets::VaultClient,
) -> Result<()> {
    use xenkeep_core::access;
    if access::credential(
        backend,
        &access::path(config, "keycloak/clients/xenkeep-provisioner"),
        "client_secret",
    )
    .await?
    .is_none()
    {
        return Err(Error::AmbiguousOutcome(
            "Keycloak service account secret missing; bootstrap admin kept".into(),
        ));
    }
    xenkeep_core::infra::complete_identity_bootstrap(config).await?;
    let admin = access::path(config, "keycloak/admin");
    if let (Some(username), Some(password)) = (
        access::credential(backend, &admin, "username").await?,
        access::credential(backend, &admin, "password").await?,
    ) {
        let username = std::str::from_utf8(username.expose_at_transport_boundary())
            .map_err(|_| Error::InvalidConfig("invalid Keycloak bootstrap identity".into()))?
            .to_owned();
        let ca = xenkeep_core::infra::SshOpenBaoInfrastructure::tls_ca_bundle(config)?;
        let identity = xenkeep_kc::Client::new(
            &format!("https://{}", access::keycloak_fqdn(config)),
            &config.keycloak.realm,
            xenkeep_kc::AdminAuth::Bootstrap { username, password },
            ca.as_deref(),
        )?;
        identity
            .remove_bootstrap_admin()
            .await
            .map_err(|error| match error {
                Error::Forbidden(_) => Error::Conflict(format!(
                    "Keycloak rejected the stored bootstrap admin; if it was already removed, delete {}/metadata/{} and rerun provision oidc",
                    admin.mount, admin.path
                )),
                error => error,
            })?;
    }
    backend
        .kv_delete_all(&admin)
        .await
        .map_err(|_| {
            Error::AmbiguousOutcome(
                "Keycloak bootstrap admin removed but its KV credential was not deleted; rerun provision oidc".into(),
            )
        })?;
    println!(
        "Keycloak bootstrap administrator removed; realm administration uses the xenkeep-provisioner service account"
    );
    Ok(())
}

async fn aggregate_identity_status(
    config: &Config,
    backend: Option<&xenkeep_secrets::VaultClient>,
    report: &mut xenkeep_core::Report,
) {
    use xenkeep_core::{ResourceReport, ResourceStatus, access};
    let discovery = async {
        let ca = xenkeep_core::infra::SshOpenBaoInfrastructure::tls_ca_bundle(config)?;
        xenkeep_kc::discovery_ready(
            &format!("https://{}", access::keycloak_fqdn(config)),
            &config.keycloak.realm,
            ca.as_deref(),
        )
        .await
    }
    .await
    .unwrap_or(false);
    let services = xenkeep_core::infra::identity_health(config).await.is_ok();
    let fresh = match backend {
        Some(backend) => {
            access::reconciliation_fresh(config, backend, std::time::SystemTime::now())
                .await
                .unwrap_or(false)
        }
        None => false,
    };
    for (name, ready) in [
        ("keycloak-discovery", discovery),
        ("identity-observability-agent-services", services),
        ("access-reconciliation", fresh),
    ] {
        report.resources.push(ResourceReport {
            name: name.into(),
            vm_id: None,
            status: if ready {
                ResourceStatus::Ready
            } else {
                ResourceStatus::Degraded
            },
        });
    }
    if let Some(backend) = backend {
        match access::credential(
            backend,
            &access::path(config, "state/backup"),
            "last_success",
        )
        .await
        {
            Ok(None) => eprintln!("no encrypted backup recorded"),
            Err(_) => eprintln!("encrypted backup status unavailable"),
            Ok(Some(value)) => {
                let age_hours = std::str::from_utf8(value.expose_at_transport_boundary())
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
                    .and_then(|recorded| {
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .ok()
                            .map(|now| now.as_secs().saturating_sub(recorded) / 3600)
                    });
                if let Some(hours) = age_hours {
                    eprintln!("last encrypted backup: {hours}h ago");
                } else {
                    eprintln!("encrypted backup status unavailable");
                }
            }
        }
    } else {
        eprintln!("encrypted backup status unavailable");
    }
    if !config.secrets.raft.members.is_empty() {
        let ready = match backend {
            Some(backend) => backend
                .raft_status()
                .await
                .and_then(|status| status.require_three_voter_ha())
                .is_ok(),
            None => false,
        };
        report.resources.push(ResourceReport {
            name: "openbao-raft".into(),
            vm_id: None,
            status: if ready {
                ResourceStatus::Ready
            } else {
                ResourceStatus::Degraded
            },
        });
    }
    let break_glass_ready = match backend {
        Some(backend) => {
            matches!(
                access::credential(backend, &access::path(config, "xo/admin"), "username").await,
                Ok(Some(_))
            ) && matches!(
                access::credential(backend, &access::path(config, "xo/admin"), "password").await,
                Ok(Some(_))
            )
        }
        None => false,
    };
    report.resources.push(ResourceReport {
        name: "xo-break-glass".into(),
        vm_id: None,
        status: if break_glass_ready {
            ResourceStatus::Ready
        } else {
            ResourceStatus::Degraded
        },
    });
}

async fn execute_ssh(
    config: &Config,
    name: &str,
    role: &str,
    principal: &str,
    dry_run: bool,
) -> Result<u8> {
    use xenkeep_core::access;
    let workload = config
        .vms
        .iter()
        .find(|vm| vm.name == name)
        .ok_or_else(|| Error::InvalidConfig("SSH requires a configured workload".into()))?;
    if !workload.enabled.is_enabled()
        || !workload
            .ssh_principals
            .iter()
            .any(|value| value == principal)
    {
        return Err(Error::Forbidden(
            "workload is disabled or does not allow this SSH principal".into(),
        ));
    }
    access::ssh_request(
        role,
        principal,
        "ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAA".into(),
    )?;
    if dry_run {
        println!(
            "SSH OIDC login, ephemeral identity and signing deferred; strict known-host verification required"
        );
        return Ok(0);
    }
    let ca = xenkeep_core::infra::SshOpenBaoInfrastructure::tls_ca_bundle(config)?;
    let unauthenticated = xenkeep_secrets::VaultClient::new(
        &config.secrets.addr,
        SecretValue::new(Vec::new()),
        ca.as_deref(),
        &config.secrets.kv_mount,
        &config.secrets.kv_prefix,
    )?;
    unauthenticated.oidc_pkce_ready().await?;
    let session = xenkeep_core::ssh::HumanSshSession::login(config, ca.as_deref()).await?;
    let human = xenkeep_secrets::VaultClient::new(
        &config.secrets.addr,
        SecretValue::new(session.token.expose_at_transport_boundary().to_vec()),
        ca.as_deref(),
        &config.secrets.kv_mount,
        &config.secrets.kv_prefix,
    )?;
    let result = async {
        let request = access::ssh_request(role, principal, session.public_key.clone())?;
        let certificate = human.sign_ssh(&request).await?;
        session
            .connect(config, &access::fqdn(config, name), principal, &certificate)
            .await
    }
    .await;
    let revocation = human.revoke_token(&session.accessor).await;
    let status = result?;
    if let Err(error) = revocation {
        eprintln!("OIDC token cleanup failed; bounded five-minute token remains: {error}");
    }
    use std::os::unix::process::ExitStatusExt;
    Ok(status
        .code()
        .and_then(|value| u8::try_from(value).ok())
        .unwrap_or_else(|| u8::try_from(128 + status.signal().unwrap_or(1)).unwrap_or(255)))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_oidc_rejects_apply_and_preflight_before_credential_access() {
        let config: Config = serde_yaml::from_str(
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
stages: {infra: none, idp: none, oidc: none}
vms:
  - {name: app01, profile: small}
"#,
        )
        .unwrap();
        let backend = xenkeep_secrets::VaultClient::new(
            &config.secrets.addr,
            SecretValue::new(Vec::new()),
            None,
            &config.secrets.kv_mount,
            &config.secrets.kv_prefix,
        )
        .unwrap();
        for dry_run in [false, true] {
            assert!(matches!(
                execute_oidc(&config, &backend, dry_run).await,
                Err(Error::UnsupportedCapability(message))
                    if message == "oidc stage is disabled (stages.oidc: none)"
            ));
        }
    }

    #[test]
    fn bao_alias_and_protected_input_are_the_same_secret_route() {
        for group in ["secrets", "bao"] {
            let cli = Cli::try_parse_from(["xenkeep", group, "unseal", "--fd", "3"]).unwrap();
            assert!(matches!(
                cli.command,
                Command::Secrets {
                    command: SecretsCommand::Unseal {
                        input: SensitiveInput {
                            fd: Some(3),
                            stdin: false
                        }
                    }
                }
            ));
        }
        assert!(
            Cli::try_parse_from(["xenkeep", "secrets", "unseal", "--stdin", "--fd", "3"]).is_err()
        );
    }

    #[test]
    fn custody_acknowledgment_and_purge_flags_reach_the_operations() {
        let cli = Cli::try_parse_from(["xenkeep", "provision", "infra", "--acknowledge-custody"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Command::Provision {
                acknowledge_custody: true,
                stage: ProvisionCommand::Infra
            }
        ));
        for route in [
            ["xenkeep", "vm", "destroy", "app01", "--purge-secrets"],
            ["xenkeep", "destroy", "vm", "app01", "--purge-secrets"],
        ] {
            let cli = Cli::try_parse_from(route).unwrap();
            assert_eq!(
                cli.command.operation(),
                Operation::DestroyVm {
                    name: "app01".into(),
                    purge_secrets: true
                }
            );
        }
    }

    #[test]
    fn credential_identity_is_canonical_and_rejects_credential_bearing_urls() {
        assert_eq!(
            credential_account("https://BAO.INVALID:8200/", "infra").unwrap(),
            "https://bao.invalid:8200|infra"
        );
        for address in [
            "http://bao.invalid",
            "https://operator:secret@bao.invalid",
            "https://bao.invalid/?token=hidden",
            "https://bao.invalid/path",
        ] {
            assert!(credential_account(address, "infra").is_err());
        }
    }
}
