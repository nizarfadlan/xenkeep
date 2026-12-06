#[tokio::main]
async fn main() -> std::process::ExitCode {
    match xenkeep_cli::run_exit_code().await {
        Ok(code) => std::process::ExitCode::from(code),
        Err(error) => {
            eprintln!("error: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
