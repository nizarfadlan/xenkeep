use std::fs::{self, DirBuilder};
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct Paths {
    pub cli: PathBuf,
    pub config: PathBuf,
    pub root: PathBuf,
    pub timeout: Duration,
}

impl Paths {
    pub fn installed() -> Self {
        Self {
            cli: PathBuf::from("/usr/local/bin/xenkeep"),
            config: PathBuf::from("/etc/xenkeep/access.yaml"),
            root: PathBuf::from("/var/lib/xenkeep"),
            timeout: Duration::from_secs(50),
        }
    }
}

pub fn run(paths: &Paths) -> u8 {
    match reconcile(paths) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("access-reconcile: {error}");
            1
        }
    }
}

fn reconcile(paths: &Paths) -> io::Result<u8> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&paths.root)?;

    let code = invoke(paths);
    let previous = paths.root.join("access-reconcile.last-success");
    if code == 0 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| io::Error::other("system clock is before the Unix epoch"))?
            .as_secs();
        write_atomic(&paths.root, &previous, now.to_string().as_bytes())?;
    }

    let last = match fs::read_to_string(&previous) {
        Ok(last) => last,
        Err(error) if error.kind() == io::ErrorKind::NotFound => "0".to_owned(),
        Err(error) => return Err(error),
    };
    let metrics = format!(
        "xenkeep_access_reconcile_success {}\nxenkeep_access_reconcile_last_success_seconds {last}\n",
        u8::from(code == 0)
    );
    write_atomic(
        &paths.root,
        &paths.root.join("access-reconcile.prom"),
        metrics.as_bytes(),
    )?;
    Ok(code)
}

fn invoke(paths: &Paths) -> u8 {
    let mut child = match Command::new(&paths.cli)
        .arg("-c")
        .arg(&paths.config)
        .arg("reconcile-access")
        .stdin(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return 127,
    };

    let deadline = Instant::now() + paths.timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return exit_code(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return 124;
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return 1;
            }
        }
    }
}

fn exit_code(status: ExitStatus) -> u8 {
    if let Some(code) = status.code() {
        u8::try_from(code).unwrap_or(1)
    } else {
        u8::try_from(128 + status.signal().unwrap_or(0)).unwrap_or(1)
    }
}

fn write_atomic(dir: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(target).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    static SPAWN: Mutex<()> = Mutex::new(());

    fn fake_cli(dir: &Path, body: &str) -> PathBuf {
        let cli = dir.join("xenkeep");
        fs::write(&cli, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o755)).unwrap();
        cli
    }

    #[test]
    fn success_records_stamp_and_metrics() {
        let _spawn = SPAWN.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cli = fake_cli(
            dir.path(),
            "printf '%s\\n' \"$@\" > \"$0.args\"; cat > \"$0.stdin\"; exit 0",
        );
        let config = dir.path().join("access.yaml");
        let root = dir.path().join("state");
        let paths = Paths {
            cli: cli.clone(),
            config: config.clone(),
            root: root.clone(),
            timeout: Duration::from_secs(2),
        };
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        assert_eq!(run(&paths), 0);

        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let args = fs::read_to_string(cli.with_file_name("xenkeep.args")).unwrap();
        assert_eq!(
            args,
            format!("-c\n{}\nreconcile-access\n", config.display())
        );
        assert!(
            fs::read(cli.with_file_name("xenkeep.stdin"))
                .unwrap()
                .is_empty()
        );
        let stamp = fs::read_to_string(root.join("access-reconcile.last-success")).unwrap();
        let stamp_seconds = stamp.parse::<u64>().unwrap();
        assert!((before..=after).contains(&stamp_seconds));
        assert_eq!(
            fs::read_to_string(root.join("access-reconcile.prom")).unwrap(),
            format!(
                "xenkeep_access_reconcile_success 1\nxenkeep_access_reconcile_last_success_seconds {stamp}\n"
            )
        );
        let mut files = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        files.sort();
        assert_eq!(
            files,
            vec!["access-reconcile.last-success", "access-reconcile.prom"]
        );
        assert_eq!(
            fs::metadata(root).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn failure_keeps_previous_stamp_and_propagates_code() {
        let _spawn = SPAWN.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cli = fake_cli(dir.path(), "exit 3");
        let config = dir.path().join("access.yaml");
        let root = dir.path().join("state");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(root.join("access-reconcile.last-success"), "1700000000").unwrap();
        let paths = Paths {
            cli,
            config,
            root: root.clone(),
            timeout: Duration::from_secs(2),
        };

        assert_eq!(run(&paths), 3);

        assert_eq!(
            fs::read_to_string(root.join("access-reconcile.last-success")).unwrap(),
            "1700000000"
        );
        assert_eq!(
            fs::read_to_string(root.join("access-reconcile.prom")).unwrap(),
            "xenkeep_access_reconcile_success 0\nxenkeep_access_reconcile_last_success_seconds 1700000000\n"
        );
    }

    #[test]
    fn missing_cli_reports_127_without_stamp() {
        let _spawn = SPAWN.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("state");
        let paths = Paths {
            cli: dir.path().join("absent"),
            config: dir.path().join("access.yaml"),
            root: root.clone(),
            timeout: Duration::from_secs(2),
        };

        assert_eq!(run(&paths), 127);

        assert!(!root.join("access-reconcile.last-success").exists());
        assert_eq!(
            fs::read_to_string(root.join("access-reconcile.prom")).unwrap(),
            "xenkeep_access_reconcile_success 0\nxenkeep_access_reconcile_last_success_seconds 0\n"
        );
    }

    #[test]
    fn timeout_kills_cli_and_reports_124() {
        let _spawn = SPAWN.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cli = fake_cli(dir.path(), "exec sleep 30");
        let root = dir.path().join("state");
        let paths = Paths {
            cli,
            config: dir.path().join("access.yaml"),
            root: root.clone(),
            timeout: Duration::from_millis(200),
        };
        let started = Instant::now();

        assert_eq!(run(&paths), 124);

        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(
            fs::read_to_string(root.join("access-reconcile.prom"))
                .unwrap()
                .starts_with("xenkeep_access_reconcile_success 0\n")
        );
    }
}
