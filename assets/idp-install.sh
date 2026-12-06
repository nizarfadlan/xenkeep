#!/bin/sh
exec /usr/bin/python3 -c "$(/usr/bin/sed '1,3d' "$0")" "$@"
# Python payload; install adjacent to deployment.py and reviewed assets.
import os
from pathlib import Path
import sys
import tempfile
sys.path.insert(0, str(Path(sys.argv[0]).resolve().parent) if sys.argv[0] != '-c' else '/usr/local/libexec')
from deployment import *

def strip_bootstrap_template(text):
    return re.sub(
        r'(?ms)^template \{\n.*?^\}\n',
        lambda match: (
            ''
            if (
                'destination = "/var/lib/xenkeep/rendered/keycloak-bootstrap.json"' in match.group(0)
                or 'keycloak/admin' in match.group(0)
            )
            else match.group(0)
        ),
        text,
    )

def entry():
    value, lock = request('idp')
    if value['operation'] == 'complete-bootstrap':
        if not all(value[name] is True for name in ('replacement_verified', 'break_glass_verified', 'recovery_custody_verified')):
            raise Incident('bootstrap removal requires verified replacement and recovery custody')
        atomic('/etc/keycloak/.bootstrap-complete', 'verified\n', 0o600)
        bootstrap = Path('/etc/keycloak/bootstrap.env')
        if bootstrap.exists():
            trusted(bootstrap, secret=True).unlink()
        Path('/var/lib/xenkeep/rendered/keycloak-bootstrap.json').unlink(missing_ok=True)
        agent = Path('/etc/xenkeep/agent.hcl')
        if agent.exists():
            contents = agent.read_text()
            for match in re.finditer(r'(?ms)^template \{\n.*?^\}\n', contents):
                block = match.group(0)
                if 'keycloak/admin' in block:
                    destination = re.search(
                        r'(?m)^\s*destination = "(/var/lib/xenkeep/rendered/secret-[0-9]+\.json)"',
                        block,
                    )
                    if destination:
                        Path(destination.group(1)).unlink(missing_ok=True)
            stripped = strip_bootstrap_template(contents)
            if stripped != contents:
                atomic(agent, stripped, 0o600)
        run(['/usr/bin/systemctl', 'restart', 'xenkeep-agent.service'])
        enable(['keycloak.service'])
        return
    selected = pins(['keycloak', 'postgresql', 'caddy', 'java21'])
    if selected['keycloak']['version'] != '26.8.2' or selected['postgresql']['version'] != '18.7' or not selected['java21']['version'].startswith('21.'):
        raise Incident('unsupported identity component version')
    for command in ('make', 'gcc', 'pkg-config', 'openssl', 'runuser', 'curl', 'systemctl'):
        if not shutil.which(command):
            raise Incident('missing preinstalled build/runtime prerequisite: ' + command)
    # Fail before package changes when source-build dependencies are missing.
    run(['/usr/bin/pkg-config', '--exists', 'openssl', 'readline', 'zlib'])
    tls()
    trusted('/etc/keycloak/database.env', secret=True)
    if not Path('/etc/keycloak/.bootstrap-complete').exists():
        trusted('/etc/keycloak/bootstrap.env', secret=True)
    atomic('/etc/xenkeep/access.yaml', value['access_config'], 0o600)
    trusted('/etc/xenkeep/access.yaml', secret=True)
    trusted('/usr/local/bin/xenkeep')
    for name in ('postgres', 'keycloak', 'caddy'):
        account(name)
    for path, user in [('/var/lib/postgresql', 'postgres'), ('/var/lib/keycloak', 'keycloak'), ('/var/lib/caddy', 'caddy')]:
        directory(path, user)
    with tempfile.TemporaryDirectory(prefix='xenkeep-idp-', dir='/run') as temporary:
        stage = Path(temporary)
        paths = {name: install_tree(name, pin, stage) for name, pin in selected.items() if name != 'postgresql'}
        pg = PREFIX / ('postgresql-' + selected['postgresql']['version'])
        source = install_tree('postgresql-source', selected['postgresql'], stage)
        if not pg.exists():
            build = stage / 'pg-build'
            shutil.copytree(source, build)
            run([str(build / 'configure'), '--prefix=' + str(pg), '--with-ssl=openssl', '--without-icu'], timeout=300, cwd=build)
            run(['/usr/bin/make', '-C', str(build), '-j2'], timeout=900)
            run(['/usr/bin/make', '-C', str(build), 'install'], timeout=180)
            atomic(pg / '.artifact-sha256', selected['postgresql']['sha256'])
        elif pg.is_symlink() or (pg / '.artifact-sha256').read_text() != selected['postgresql']['sha256']:
            raise Incident('PostgreSQL installation has conflicting provenance')
    # Stable links are root-owned; no service user may change an installed executable.
    paths['postgresql'] = pg
    for name, path in paths.items():
        link = PREFIX / name
        if link.exists() and not link.is_symlink():
            raise Incident('conflicting component installation')
        temporary = PREFIX / ('.' + name + '-current')
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(path.name)
        os.replace(temporary, link)
    keycloak_data = paths['keycloak'] / 'data'
    if keycloak_data.is_dir() and not keycloak_data.is_symlink():
        if any(keycloak_data.iterdir()):
            raise Incident('Keycloak archive contains unexpected runtime state')
        keycloak_data.rmdir()
    if not keycloak_data.exists():
        keycloak_data.symlink_to('/var/lib/keycloak', target_is_directory=True)
    run([str(paths['keycloak'] / 'bin/kc.sh'), 'build', '--db=postgres', '--health-enabled=true', '--metrics-enabled=true'],
        env={'PATH': '/usr/bin:/bin', 'JAVA_HOME': str(paths['java21']), 'HOME': '/var/lib/keycloak'})
    atomic('/etc/keycloak/keycloak.conf', f'''db=postgres
 db-url=jdbc:postgresql://127.0.0.1:5432/keycloak
 db-username=keycloak
 hostname=https://{value['host']}
 http-enabled=true
 http-host=127.0.0.1
 http-port=8080
 proxy-headers=xforwarded
 proxy-trusted-addresses=127.0.0.1,::1
 http-management-host=127.0.0.1
 health-enabled=true
 metrics-enabled=true
'''.replace('\n ', '\n'))
    atomic('/usr/local/libexec/access-reconcile.py', trusted(ASSETS / 'access-reconcile.py').read_bytes(), 0o700)
    proxy = trusted(ASSETS / 'proxy.conf').read_text().replace('@HOST@', value['host']).replace('@ADDRESS@', ip_literal(value['address'])).replace('@MANAGEMENT@', value['management_cidr']).replace('@LOGIN@', ' '.join(value['login_cidrs']))
    atomic('/etc/caddy/Caddyfile', proxy)
    # The proxy alone owns TLS keys; service credentials are delivered by Agent.
    for filename in ('server.crt', 'server.key', 'ca.crt'):
        atomic('/etc/caddy/tls/' + filename, Path('/etc/xenkeep/tls/' + filename).read_bytes(), 0o600, 'caddy')
    atomic('/usr/local/libexec/postgresql-bootstrap.sh', trusted(ASSETS / 'postgresql-bootstrap.sh').read_bytes(), 0o700)
    atomic('/usr/local/libexec/postgresql-recovery.py', trusted(ASSETS / 'postgresql-recovery.py').read_bytes(), 0o700)
    for name in ('postgresql-xcp.service', 'keycloak.service', 'caddy.service', 'access-reconcile.service', 'access-reconcile.timer'):
        unit(name)
    run(['/usr/local/libexec/postgresql-bootstrap.sh'], data=b'{"operation":"initialize"}')
    enable(['postgresql-xcp.service'])
    run(['/usr/local/libexec/postgresql-bootstrap.sh'], data=b'{"operation":"ensure-database"}')
    enable(['keycloak.service', 'caddy.service', 'access-reconcile.timer'])
    ready('http://127.0.0.1:9000/health/ready')
    ready('https://' + value['host'] + '/realms/master/.well-known/openid-configuration',
          ['--cacert', '/etc/xenkeep/tls/ca.crt', '--resolve', value['host'] + ':443:' + ip_literal(value['address'])])

main(entry)
