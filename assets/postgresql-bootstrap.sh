#!/usr/bin/python3
import json
import os
from pathlib import Path
from deployment import *

def entry():
    if os.geteuid() != 0 or len(os.sys.argv) != 1:
        raise Incident('root structured-stdin helper required')
    os.umask(0o077)
    value = json.loads(os.sys.stdin.buffer.read(1024))
    if value not in ({'operation': 'initialize'}, {'operation': 'ensure-database'}):
        raise Incident('invalid PostgreSQL operation')
    binary = '/opt/xenkeep/postgresql/bin/'
    data = Path('/var/lib/postgresql/data')
    if value['operation'] == 'initialize':
        if not (data / 'PG_VERSION').exists():
            if data.exists() and any(data.iterdir()):
                raise Incident('refusing to initialize nonempty PostgreSQL directory')
            directory(data, 'postgres')
            run([binary + 'initdb', '-D', str(data), '--auth-local=peer', '--auth-host=scram-sha-256', '--encoding=UTF8'], user='postgres')
        if (data / 'PG_VERSION').read_text().strip() != '18':
            raise Incident('incompatible PostgreSQL data version')
        atomic(data / 'postgresql.auto.conf', "listen_addresses = '127.0.0.1'\nport = 5432\npassword_encryption = 'scram-sha-256'\nunix_socket_directories = '/run/postgresql-xcp'\n", 0o600, 'postgres')
        atomic(data / 'pg_hba.conf', 'local all postgres peer\nhost keycloak keycloak 127.0.0.1/32 scram-sha-256\n', 0o600, 'postgres')
        return
    lines = trusted('/etc/keycloak/database.env', secret=True).read_text().splitlines()
    values = [line.removeprefix('KC_DB_PASSWORD=') for line in lines if line.startswith('KC_DB_PASSWORD=')]
    if len(values) != 1 or not re.fullmatch(r'[a-zA-Z0-9_-]{32,256}', values[0]):
        raise Incident('Agent database password must be a 32-256 character URL-safe secret')
    password = values[0]
    # No password reset on rerun; credentials are rotated only by an explicit rotation.
    sql = ("SELECT 'CREATE ROLE keycloak LOGIN PASSWORD ''" + password + "''' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='keycloak')\\gexec\n"
           "SELECT 'CREATE DATABASE keycloak OWNER keycloak' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='keycloak')\\gexec\n")
    run([binary + 'psql', '-h', '/run/postgresql-xcp', '-U', 'postgres', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1'], data=sql.encode(), user='postgres')
    env = dict(os.environ, PGPASSWORD=password)
    run([binary + 'psql', '-h', '127.0.0.1', '-U', 'keycloak', '-d', 'keycloak', '-v', 'ON_ERROR_STOP=1', '-c', 'SELECT 1'], env=env)

main(entry)
