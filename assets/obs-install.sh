#!/bin/sh
exec /usr/bin/python3 -c "$(/usr/bin/sed '1,3d' "$0")" "$@"
# Python payload; install adjacent to deployment.py and reviewed assets.
from pathlib import Path
import sys
import tempfile
sys.path.insert(0, '/usr/local/libexec')
from deployment import *

def service(name, binary, arguments):
    atomic('/etc/systemd/system/' + name + '.service', f'''[Unit]
Description=Managed {name} observability service
After=network-online.target
Wants=network-online.target
[Service]
User={name}
Group={name}
{('EnvironmentFile=/etc/xenkeep/alloy.env' if name == 'alloy' else '')}
ExecStart={binary} {arguments}
Restart=on-failure
RestartSec=5
StateDirectory={name}
StateDirectoryMode=0700
WorkingDirectory=/var/lib/{name}
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/{name}
[Install]
WantedBy=multi-user.target
''')

IDENTITY_PROBE = '''#!/usr/bin/python3
import json
import os
import ssl
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
issuer = __ISSUER__
success = 0
try:
    context = ssl.create_default_context(cafile='/etc/xenkeep/tls/ca.crt')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    with opener.open(issuer + '/.well-known/openid-configuration', timeout=5) as response:
        discovery = json.loads(response.read(65537))
        success = int(isinstance(discovery, dict) and discovery.get('issuer') == issuer and response.url == issuer + '/.well-known/openid-configuration')
except (OSError, ValueError, urllib.error.URLError):
    pass
output = Path('/var/lib/node-exporter/textfile/identity.prom')
fd, temporary = tempfile.mkstemp(prefix='.identity-', dir=output.parent)
try:
    with os.fdopen(fd, 'w') as stream:
        stream.write(f'xenkeep_identity_discovery_success {success}\\n')
        stream.write(f'xenkeep_identity_discovery_checked_seconds {int(time.time())}\\n')
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, 0o644)
    os.replace(temporary, output)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
'''

def identity_health(issuer):
    atomic('/usr/local/libexec/xenkeep-identity-health', IDENTITY_PROBE.replace('__ISSUER__', repr(issuer)), 0o755)
    atomic('/etc/systemd/system/xenkeep-identity-health.service', '''[Unit]
Description=Verified identity discovery probe
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/libexec/xenkeep-identity-health
TimeoutStartSec=15
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/node-exporter/textfile
''')
    atomic('/etc/systemd/system/xenkeep-identity-health.timer', '''[Unit]
Description=Refresh measured identity discovery health
[Timer]
OnBootSec=15s
OnUnitActiveSec=60s
[Install]
WantedBy=timers.target
''')

def entry():
    value, lock = request('obs')
    selected = pins(['prometheus', 'grafana', 'loki', 'alloy', 'node-exporter', 'caddy'])
    for command in ('dpkg-deb', 'curl'):
        if not shutil.which(command):
            raise Incident('missing preinstalled prerequisite: ' + command)
    tls()
    trusted('/etc/grafana/secret.env', secret=True)
    for name in selected:
        account(name)
        directory('/var/lib/' + name, name)
    with tempfile.TemporaryDirectory(prefix='xenkeep-obs-', dir='/run') as temporary:
        paths = {name: install_tree(name, pin, Path(temporary)) for name, pin in selected.items()}
    for filename in ('server.crt', 'server.key', 'ca.crt'):
        atomic('/etc/caddy/tls/' + filename, Path('/etc/xenkeep/tls/' + filename).read_bytes(), 0o600, 'caddy')
    for filename in ('prometheus.yml', 'loki.yaml', 'alloy.conf'):
        atomic('/etc/xenkeep/' + filename, trusted(ASSETS / filename).read_bytes())
    atomic('/etc/grafana/ca.crt', Path('/etc/xenkeep/tls/ca.crt').read_bytes())
    atomic('/etc/xenkeep/alloy.env', f'XENKEEP_LOKI_URL=https://{value["host"]}/loki/api/v1/push\n')
    # Public CA only: neither log agent needs access to the server private key.
    atomic('/etc/xenkeep/audit-ca.crt', trusted('/etc/xenkeep/tls/ca.crt').read_bytes())
    groups = value['groups']
    issuer = 'https://' + value['keycloak_host'] + '/realms/' + value['realm']
    atomic('/etc/grafana/grafana.ini', f'''[paths]
data = /var/lib/grafana
logs = /var/lib/grafana/logs
plugins = /var/lib/grafana/plugins
[server]
http_addr = 127.0.0.1
http_port = 3000
root_url = https://{value['host']}/
enforce_domain = true
domain = {value['host']}
[security]
cookie_secure = true
cookie_samesite = lax
disable_gravatar = true
[users]
allow_sign_up = false
[auth]
disable_login_form = false
[auth.generic_oauth]
enabled = true
name = Infrastructure identity
client_id = grafana
scopes = openid profile email groups
auth_url = {issuer}/protocol/openid-connect/auth
token_url = {issuer}/protocol/openid-connect/token
api_url = {issuer}/protocol/openid-connect/userinfo
login_attribute_path = preferred_username
email_attribute_path = email
groups_attribute_path = groups
allowed_groups = {groups['admin']} {groups['operator']} {groups['viewer']}
role_attribute_path = contains(groups[*], '{groups['admin']}') && 'Admin' || contains(groups[*], '{groups['operator']}') && 'Editor' || contains(groups[*], '{groups['viewer']}') && 'Viewer'
role_attribute_strict = true
skip_org_role_sync = false
allow_assign_grafana_admin = false
use_pkce = true
use_refresh_token = true
tls_client_ca = /etc/grafana/ca.crt
tls_skip_verify_insecure = false
[analytics]
reporting_enabled = false
check_for_updates = false
check_for_plugin_updates = false
''')
    atomic('/etc/systemd/system/grafana-server.service', f'''[Unit]
Description=Grafana OIDC with strict allowed groups
After=network-online.target
[Service]
User=grafana
Group=grafana
EnvironmentFile=/etc/grafana/secret.env
EnvironmentFile=-/etc/grafana/oauth.env
ExecStart={paths['grafana']}/bin/grafana server --homepath={paths['grafana']} --config=/etc/grafana/grafana.ini
Restart=on-failure
StateDirectory=grafana
StateDirectoryMode=0700
WorkingDirectory=/var/lib/grafana
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/grafana
[Install]
WantedBy=multi-user.target
''')
    service('prometheus', paths['prometheus'] / 'prometheus', '--config.file=/etc/xenkeep/prometheus.yml --storage.tsdb.path=/var/lib/prometheus --storage.tsdb.retention.time=15d --web.listen-address=127.0.0.1:9090')
    service('loki', paths['loki'] / 'loki-linux-amd64', '-config.file=/etc/xenkeep/loki.yaml')
    service('alloy', paths['alloy'] / 'alloy-linux-amd64', 'run --storage.path=/var/lib/alloy --server.http.listen-addr=127.0.0.1:12345 /etc/xenkeep/alloy.conf')
    link = PREFIX / 'alloy'
    if link.exists() and not link.is_symlink():
        raise Incident('conflicting Alloy installation')
    temporary = PREFIX / '.alloy-current'
    temporary.unlink(missing_ok=True)
    temporary.symlink_to(paths['alloy'].name)
    os.replace(temporary, link)
    unit('audit-shipper.service')
    # Installed on backend hosts by hardening, not started on an unrelated obs VM.
    run(['/usr/sbin/usermod', '-a', '-G', 'systemd-journal', 'alloy'])
    service('node-exporter', paths['node-exporter'] / 'node_exporter', '--web.listen-address=127.0.0.1:9100 --collector.systemd --collector.systemd.unit-include=(openbao|vault|vault-agent|openbao-agent|access-reconcile|audit-shipper)[.]service --collector.textfile.directory=/var/lib/node-exporter/textfile')
    directory('/var/lib/node-exporter/textfile', 'root', 0o755)
    identity_health(issuer)
    atomic('/etc/caddy/Caddyfile', f'''{{
    admin 127.0.0.1:2019
    auto_https off
}}
https://{value['host']} {{
    bind {ip_literal(value['address'])}
    tls /etc/caddy/tls/server.crt /etc/caddy/tls/server.key
    @management remote_ip {value['management_cidr']}
    handle @management {{
        handle /loki/api/v1/push {{
            reverse_proxy 127.0.0.1:3100
        }}
        reverse_proxy 127.0.0.1:3000
    }}
    respond 403
}}
''')
    # Caddy uses the same reviewed unit on identity and observability machines.
    link = PREFIX / 'caddy'
    if link.exists() and not link.is_symlink():
        raise Incident('conflicting Caddy installation')
    temporary = PREFIX / '.caddy-current'
    temporary.unlink(missing_ok=True)
    temporary.symlink_to(paths['caddy'].name)
    os.replace(temporary, link)
    unit('caddy.service')
    enable(['prometheus.service', 'loki.service', 'alloy.service', 'node-exporter.service', 'grafana-server.service', 'caddy.service'])
    enable(['xenkeep-identity-health.timer'])
    for endpoint in ('http://127.0.0.1:9090/-/ready', 'http://127.0.0.1:3100/ready', 'http://127.0.0.1:12345/-/ready', 'http://127.0.0.1:3000/api/health'):
        ready(endpoint)

main(entry)
