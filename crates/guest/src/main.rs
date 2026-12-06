//! Guest-side tasks; each migrated guest script is one subcommand (ADR-0006).
mod access_reconcile;

use std::process::ExitCode;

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
        _ => {
            eprintln!("usage: xenkeep-guest access-reconcile");
            ExitCode::from(2)
        }
    }
}
