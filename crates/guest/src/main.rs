//! Guest-side tasks shipped as one static binary (ADR-0007).
mod access_reconcile;
mod artifact;
mod common;
mod coredns_bootstrap;
mod dns_manager;
mod enroll;
mod identity_probe;
mod idp_install;
mod obs_install;
mod openbao_install;
mod postgresql_recovery;

use std::process::ExitCode;

fn report(result: Result<(), common::Incident>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", error.message);
            ExitCode::from(error.code)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["access-reconcile"] => {
            ExitCode::from(access_reconcile::run(&access_reconcile::Paths::installed()))
        }
        ["coredns-bootstrap"] => ExitCode::from(coredns_bootstrap::run()),
        ["dns-manager", ..] => ExitCode::from(dns_manager::run(&args[1..])),
        ["enroll", operation] => report(enroll::dispatch(operation)),
        ["openbao-install"] => report(openbao_install::dispatch()),
        ["openbao-install", "firewall"] => report(openbao_install::firewall()),
        ["idp-install"] => ExitCode::from(idp_install::run()),
        ["obs-install"] => ExitCode::from(obs_install::run()),
        ["identity-probe"] => ExitCode::from(identity_probe::run()),
        ["postgresql-recovery", ..] => ExitCode::from(postgresql_recovery::run(&args[1..])),
        _ => {
            eprintln!(
                "usage: xenkeep-guest <access-reconcile|coredns-bootstrap|dns-manager|enroll|openbao-install|idp-install|obs-install|identity-probe|postgresql-recovery> ..."
            );
            ExitCode::from(2)
        }
    }
}
