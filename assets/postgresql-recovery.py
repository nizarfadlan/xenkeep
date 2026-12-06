#!/usr/bin/python3
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

BIN = "/opt/xenkeep/postgresql/bin/"
SOCKET = "/run/postgresql-xcp"
DATA = Path("/var/lib/postgresql/data")
PASSWORD_RE = re.compile(rb"[A-Za-z0-9_-]{32,256}\Z")
MAGIC = b"XCPPG1\0"
MAX_GLOBALS = 4 * 1024 * 1024
MAX_DUMP = 256 * 1024 * 1024


def run_as_postgres(binary, args, **kwargs):
    return subprocess.run(
        ["/usr/sbin/runuser", "-u", "postgres", "--", BIN + binary, *args],
        check=False,
        **kwargs,
    )


def check_empty(require_idle=False):
    if not (DATA / "PG_VERSION").is_file() or (DATA / "PG_VERSION").read_text().strip() != "18":
        return False
    idle = "AND NOT EXISTS (SELECT FROM pg_stat_activity WHERE datname IS NOT NULL AND datname NOT IN ('template0','template1') AND pid <> pg_backend_pid())" if require_idle else ""
    global_query = """SELECT CASE WHEN
      EXISTS (SELECT FROM pg_database WHERE datname = 'keycloak')
      AND NOT EXISTS (SELECT FROM pg_database WHERE datallowconn AND datname NOT IN ('postgres','template0','template1','keycloak'))
      AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname NOT IN ('postgres','keycloak') AND rolname NOT LIKE 'pg_%')
      AND NOT EXISTS (SELECT FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','public') AND nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                      WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                      WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
                      WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_extension WHERE extname <> 'plpgsql')
      """ + idle + " THEN 'empty' ELSE 'nonempty' END"
    database_query = """SELECT CASE WHEN
      NOT EXISTS (SELECT FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','public') AND nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                      WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                      WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
                      WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%')
      AND NOT EXISTS (SELECT FROM pg_extension WHERE extname <> 'plpgsql')
      THEN 'empty' ELSE 'nonempty' END"""
    for database, query in (("postgres", global_query), ("keycloak", database_query)):
        result = run_as_postgres(
            "psql",
            ["-X", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-h", SOCKET, "-U", "postgres", "-d", database, "-c", query],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            text=True,
        )
        if result.returncode:
            return None
        if result.stdout.strip() != "empty":
            return False
    return True


def read_exact(stream, length):
    data = bytearray(length)
    view = memoryview(data)
    offset = 0
    while offset < length:
        count = stream.readinto(view[offset:])
        if not count:
            raise ValueError("truncated restore request")
        offset += count
    return bytes(data)


def backup(binary, args):
    os.execv("/usr/sbin/runuser", ["runuser", "-u", "postgres", "--", BIN + binary, *args])


def restore():
    header = read_exact(sys.stdin.buffer, len(MAGIC) + 24)
    if not header.startswith(MAGIC):
        sys.exit(4)
    password_size, globals_size, dump_size = struct.unpack("!QQQ", header[len(MAGIC):])
    if not 32 <= password_size <= 256 or not 1 <= globals_size <= MAX_GLOBALS or not 1 <= dump_size <= MAX_DUMP:
        sys.exit(4)
    password = read_exact(sys.stdin.buffer, password_size)
    if not PASSWORD_RE.fullmatch(password):
        sys.exit(4)
    globals_sql = read_exact(sys.stdin.buffer, globals_size)
    empty = check_empty()
    if empty is None:
        sys.exit(1)
    if not empty:
        sys.exit(3)

    subprocess.run(["/usr/bin/systemctl", "stop", "keycloak.service"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    empty = check_empty(require_idle=True)
    if empty is None:
        sys.exit(1)
    if not empty:
        sys.exit(3)
    for binary, args in (
        ("dropdb", ["-h", SOCKET, "-U", "postgres", "--if-exists", "keycloak"]),
        ("dropuser", ["-h", SOCKET, "-U", "postgres", "--if-exists", "keycloak"]),
        ("createdb", ["-h", SOCKET, "-U", "postgres", "keycloak"]),
    ):
        if run_as_postgres(binary, args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}).returncode:
            sys.exit(1)

    # PostgreSQL documents the bootstrap-role CREATE ROLE conflict as expected; omit that generated statement.
    lines = globals_sql.splitlines(keepends=True)
    bootstrap_role = [line for line in lines if line.strip() == b"CREATE ROLE postgres;"]
    if len(bootstrap_role) != 1:
        sys.exit(4)
    globals_sql = b"".join(line for line in lines if line.strip() != b"CREATE ROLE postgres;")
    result = run_as_postgres(
        "psql",
        ["-X", "-v", "ON_ERROR_STOP=1", "-h", SOCKET, "-U", "postgres", "-d", "postgres"],
        input=globals_sql,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    if result.returncode:
        sys.exit(1)
    if run_as_postgres("psql", ["-X", "-v", "ON_ERROR_STOP=1", "-h", SOCKET, "-U", "postgres", "-d", "postgres", "-c", "ALTER DATABASE keycloak OWNER TO keycloak"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}).returncode:
        sys.exit(1)

    importer = subprocess.Popen(
        ["/usr/sbin/runuser", "-u", "postgres", "--", BIN + "pg_restore", "--exit-on-error", "--no-owner", "--no-acl", "--role=keycloak", "-h", SOCKET, "-U", "postgres", "-d", "keycloak"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    try:
        remaining = dump_size
        while remaining:
            chunk = sys.stdin.buffer.read(min(1024 * 1024, remaining))
            if not chunk:
                importer.kill()
                importer.wait()
                sys.exit(4)
            importer.stdin.write(chunk)
            remaining -= len(chunk)
        importer.stdin.close()
        if importer.wait():
            sys.exit(1)
    except (BrokenPipeError, OSError):
        importer.kill()
        importer.wait()
        sys.exit(1)

    sql = b"ALTER ROLE keycloak WITH PASSWORD '" + password + b"';\n"
    if run_as_postgres("psql", ["-X", "-v", "ON_ERROR_STOP=1", "-h", SOCKET, "-U", "postgres", "-d", "postgres"], input=sql, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}).returncode:
        sys.exit(1)

    fd, temporary = tempfile.mkstemp(prefix=".database.env.", dir="/etc/keycloak")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(b"KC_DB_PASSWORD=" + password + b"\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, "/etc/keycloak/database.env")
        directory = os.open("/etc/keycloak", os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    subprocess.run(["/usr/bin/systemctl", "restart", "keycloak.service"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sys.stdout.buffer.write(b"restored\n")


def main():
    if os.geteuid() != 0 or len(sys.argv) != 2:
        sys.exit(4)
    action = sys.argv[1]
    if action == "backup-db":
        backup("pg_dump", ["--no-password", "--format=custom", "--no-owner", "--no-acl", "-h", SOCKET, "-U", "postgres", "-d", "keycloak"])
    if action == "backup-globals":
        backup("pg_dumpall", ["--no-password", "--globals-only", "--no-role-passwords", "--no-tablespaces", "-h", SOCKET, "-U", "postgres"])
    if action == "check-empty":
        empty = check_empty()
        sys.exit(1 if empty is None else (0 if empty else 3))
    if action == "restore":
        restore()
        return
    sys.exit(4)


if __name__ == "__main__":
    main()
