use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

const BIN: &str = "/opt/xenkeep/postgresql/bin/";
const SOCKET: &str = "/run/postgresql-xcp";
const MAGIC: &[u8; 7] = b"XCPPG1\0";
const MAX_GLOBALS: u64 = 4 * 1024 * 1024;
const MAX_DUMP: u64 = 256 * 1024 * 1024;

#[derive(Debug)]
struct Incident {
    code: u8,
    message: &'static str,
}

fn invalid() -> Incident {
    Incident {
        code: 4,
        message: "invalid restore request",
    }
}

fn failed(_: impl Sized) -> Incident {
    Incident {
        code: 1,
        message: "postgresql recovery failed",
    }
}

// The dump stays in the caller's stream and is copied to pg_restore with bounded memory.
struct Frame {
    password: Vec<u8>,
    globals: Vec<u8>,
    dump_size: u64,
}

fn parse_frame(stream: &mut impl Read) -> Result<Frame, Incident> {
    let mut magic = [0; 7];
    stream.read_exact(&mut magic).map_err(|_| invalid())?;
    if &magic != MAGIC {
        return Err(invalid());
    }
    let mut sizes = [0_u64; 3];
    for size in &mut sizes {
        let mut bytes = [0; 8];
        stream.read_exact(&mut bytes).map_err(|_| invalid())?;
        *size = u64::from_be_bytes(bytes);
    }
    let [password_size, globals_size, dump_size] = sizes;
    if !(32..=256).contains(&password_size)
        || !(1..=MAX_GLOBALS).contains(&globals_size)
        || !(1..=MAX_DUMP).contains(&dump_size)
    {
        return Err(invalid());
    }
    let mut password = vec![0; usize::try_from(password_size).map_err(|_| invalid())?];
    stream.read_exact(&mut password).map_err(|_| invalid())?;
    if !password
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(invalid());
    }
    let mut globals = vec![0; usize::try_from(globals_size).map_err(|_| invalid())?];
    stream.read_exact(&mut globals).map_err(|_| invalid())?;
    Ok(Frame {
        password,
        globals,
        dump_size,
    })
}

fn postgres(binary: &str, args: &[&str]) -> Command {
    let mut command = Command::new("/usr/sbin/runuser");
    command
        .args(["-u", "postgres", "--"])
        .arg(format!("{BIN}{binary}"))
        .args(args);
    command
}

fn quiet(command: &mut Command) -> &mut Command {
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
}

fn successful(command: &mut Command) -> Result<(), Incident> {
    if command.status().map_err(failed)?.success() {
        Ok(())
    } else {
        Err(failed(()))
    }
}

fn psql(data: &[u8]) -> Result<(), Incident> {
    let mut command = postgres(
        "psql",
        &[
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            SOCKET,
            "-U",
            "postgres",
            "-d",
            "postgres",
        ],
    );
    let mut child = quiet(&mut command)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(failed)?;
    let written = child
        .stdin
        .take()
        .ok_or_else(|| failed(()))
        .and_then(|mut input| input.write_all(data).map_err(failed));
    if let Err(error) = written {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    if child.wait().map_err(failed)?.success() {
        Ok(())
    } else {
        Err(failed(()))
    }
}

fn check_empty(require_idle: bool) -> Result<bool, Incident> {
    if fs::read_to_string("/var/lib/postgresql/data/PG_VERSION")
        .map(|s| s.trim() != "18")
        .unwrap_or(true)
    {
        return Ok(false);
    }
    let objects = "NOT EXISTS (SELECT FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','public') AND nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_extension WHERE extname <> 'plpgsql')";
    let idle = if require_idle {
        "AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE datname IS NOT NULL AND datname NOT IN ('template0','template1') AND pid <> pg_backend_pid())"
    } else {
        ""
    };
    let global = format!(
        "SELECT CASE WHEN EXISTS (SELECT FROM pg_database WHERE datname = 'keycloak') AND NOT EXISTS (SELECT FROM pg_database WHERE datallowconn AND datname NOT IN ('postgres','template0','template1','keycloak')) AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname NOT IN ('postgres','keycloak') AND rolname NOT LIKE 'pg_%') AND {objects} {idle} THEN 'empty' ELSE 'nonempty' END"
    );
    let database = format!("SELECT CASE WHEN {objects} THEN 'empty' ELSE 'nonempty' END");
    for (name, query) in [("postgres", global), ("keycloak", database)] {
        let mut command = postgres(
            "psql",
            &[
                "-X",
                "-A",
                "-t",
                "-v",
                "ON_ERROR_STOP=1",
                "-h",
                SOCKET,
                "-U",
                "postgres",
                "-d",
                name,
                "-c",
                &query,
            ],
        );
        let output = quiet(&mut command)
            .stdout(Stdio::piped())
            .output()
            .map_err(failed)?;
        if !output.status.success() {
            return Err(failed(()));
        }
        if output.stdout.trim_ascii() != b"empty" {
            return Ok(false);
        }
    }
    Ok(true)
}

fn require_empty(idle: bool) -> Result<(), Incident> {
    if check_empty(idle)? {
        Ok(())
    } else {
        Err(Incident {
            code: 3,
            message: "postgresql restore target is not empty",
        })
    }
}

fn systemctl(action: &str) -> Result<(), Incident> {
    successful(
        Command::new("/usr/bin/systemctl")
            .args([action, "keycloak.service"])
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    )
}

fn restore(stream: &mut impl Read) -> Result<(), Incident> {
    let frame = parse_frame(stream)?;
    require_empty(false)?;
    systemctl("stop")?;
    require_empty(true)?;
    for (binary, args) in [
        (
            "dropdb",
            vec!["-h", SOCKET, "-U", "postgres", "--if-exists", "keycloak"],
        ),
        (
            "dropuser",
            vec!["-h", SOCKET, "-U", "postgres", "--if-exists", "keycloak"],
        ),
        ("createdb", vec!["-h", SOCKET, "-U", "postgres", "keycloak"]),
    ] {
        successful(quiet(&mut postgres(binary, &args)))?;
    }
    let is_bootstrap = |line: &&[u8]| line.trim_ascii() == b"CREATE ROLE postgres;";
    if frame
        .globals
        .split_inclusive(|b| *b == b'\n')
        .filter(is_bootstrap)
        .count()
        != 1
    {
        return Err(invalid());
    }
    let globals: Vec<u8> = frame
        .globals
        .split_inclusive(|b| *b == b'\n')
        .filter(|line| !is_bootstrap(line))
        .flatten()
        .copied()
        .collect();
    psql(&globals)?;
    successful(quiet(&mut postgres(
        "psql",
        &[
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            SOCKET,
            "-U",
            "postgres",
            "-d",
            "postgres",
            "-c",
            "ALTER DATABASE keycloak OWNER TO keycloak",
        ],
    )))?;
    let mut importer = quiet(&mut postgres(
        "pg_restore",
        &[
            "--exit-on-error",
            "--no-owner",
            "--no-acl",
            "--role=keycloak",
            "-h",
            SOCKET,
            "-U",
            "postgres",
            "-d",
            "keycloak",
        ],
    ))
    .stdin(Stdio::piped())
    .spawn()
    .map_err(failed)?;
    let copied = (|| {
        let mut input = importer.stdin.take().ok_or_else(|| failed(()))?;
        let count = io::copy(&mut stream.take(frame.dump_size), &mut input).map_err(failed)?;
        if count != frame.dump_size {
            return Err(invalid());
        }
        Ok(())
    })();
    if let Err(error) = copied {
        let _ = importer.kill();
        let _ = importer.wait();
        return Err(error);
    }
    if !importer.wait().map_err(failed)?.success() {
        return Err(failed(()));
    }
    let mut sql = b"ALTER ROLE keycloak WITH PASSWORD '".to_vec();
    sql.extend_from_slice(&frame.password);
    sql.extend_from_slice(b"';\n");
    psql(&sql)?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".database.env.")
        .tempfile_in("/etc/keycloak")
        .map_err(failed)?;
    temporary.write_all(b"KC_DB_PASSWORD=").map_err(failed)?;
    temporary.write_all(&frame.password).map_err(failed)?;
    temporary.write_all(b"\n").map_err(failed)?;
    temporary.as_file().sync_all().map_err(failed)?;
    temporary
        .persist("/etc/keycloak/database.env")
        .map_err(failed)?;
    File::open("/etc/keycloak")
        .and_then(|file| file.sync_all())
        .map_err(failed)?;
    systemctl("restart")?;
    io::stdout().write_all(b"restored\n").map_err(failed)
}

pub fn run(args: &[String]) -> u8 {
    if !rustix::process::geteuid().is_root() || args.len() != 1 {
        return 4;
    }
    let result = match args[0].as_str() {
        "backup-db" => {
            let _ = postgres(
                "pg_dump",
                &[
                    "--no-password",
                    "--format=custom",
                    "--no-owner",
                    "--no-acl",
                    "-h",
                    SOCKET,
                    "-U",
                    "postgres",
                    "-d",
                    "keycloak",
                ],
            )
            .exec();
            Err(failed(()))
        }
        "backup-globals" => {
            let _ = postgres(
                "pg_dumpall",
                &[
                    "--no-password",
                    "--globals-only",
                    "--no-role-passwords",
                    "--no-tablespaces",
                    "-h",
                    SOCKET,
                    "-U",
                    "postgres",
                ],
            )
            .exec();
            Err(failed(()))
        }
        "check-empty" => require_empty(false),
        "restore" => restore(&mut io::stdin().lock()),
        _ => return 4,
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{}", error.message);
            error.code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn encoded(password: &[u8], globals: &[u8], dump: &[u8]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        for size in [password.len(), globals.len(), dump.len()] {
            bytes.extend_from_slice(&(size as u64).to_be_bytes());
        }
        bytes.extend_from_slice(password);
        bytes.extend_from_slice(globals);
        bytes.extend_from_slice(dump);
        bytes
    }

    #[test]
    fn rejects_bad_magic() {
        let mut bytes = encoded(&[b'a'; 32], b"globals", b"dump");
        bytes[0] = b'?';
        assert!(matches!(
            parse_frame(&mut bytes.as_slice()),
            Err(Incident { code: 4, .. })
        ));
    }

    #[test]
    fn rejects_short_password() {
        let bytes = encoded(&[b'a'; 31], b"globals", b"dump");
        assert!(matches!(
            parse_frame(&mut bytes.as_slice()),
            Err(Incident { code: 4, .. })
        ));
    }

    #[test]
    fn rejects_oversize_globals_before_reading_body() {
        let mut bytes = MAGIC.to_vec();
        for size in [32, MAX_GLOBALS + 1, 1] {
            bytes.extend_from_slice(&size.to_be_bytes());
        }
        assert!(matches!(
            parse_frame(&mut bytes.as_slice()),
            Err(Incident { code: 4, .. })
        ));
    }

    #[test]
    fn valid_frame_round_trips_without_consuming_dump() {
        let password = [b'a'; 32];
        let globals = b"CREATE ROLE postgres;\nCREATE ROLE keycloak;\n";
        let dump = b"custom dump";
        let mut stream = Cursor::new(encoded(&password, globals, dump));
        let frame = parse_frame(&mut stream).expect("valid frame");
        assert_eq!(frame.password, password);
        assert_eq!(frame.globals, globals);
        let mut remaining = Vec::new();
        stream.read_to_end(&mut remaining).expect("read dump");
        assert_eq!(frame.dump_size, dump.len() as u64);
        assert_eq!(remaining, dump);
    }

    #[test]
    fn rejects_invalid_password_and_truncated_globals() {
        let mut bytes = encoded(&[b'\''; 32], b"globals", b"dump");
        assert!(matches!(
            parse_frame(&mut bytes.as_slice()),
            Err(Incident { code: 4, .. })
        ));
        bytes = encoded(&[b'a'; 32], b"globals", b"dump");
        bytes.truncate(7 + 24 + 32 + 2);
        assert!(matches!(
            parse_frame(&mut bytes.as_slice()),
            Err(Incident { code: 4, .. })
        ));
    }
}
