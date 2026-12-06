#!/bin/sh
# Fixed, no-argument root helper. All caller-controlled data is validated JSON on stdin.
exec /usr/bin/python3 -c "$(/usr/bin/sed '1,3d;$d' "$0")" "$@"
import hashlib
import http.client
import ipaddress
import json
import os
import pathlib
import pwd
import grp
import re
import shutil
import stat
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import zipfile
MAX_REQUEST = 1024 * 1024
MAX_ARCHIVE = 512 * 1024 * 1024

class Incident(Exception):
    def __init__(self, message, code=4):
        super().__init__(message)
        self.code = code

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Incident('duplicate request key')
        result[key] = value
    return result

def run(argv):
    try:
        subprocess.run(argv, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=180)
    except (OSError, subprocess.SubprocessError):
        raise Incident('OpenBao installation command failed', 1)

def atomic(path, data, mode, uid=0, gid=0):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.xenkeep-', dir=path.parent)
    try:
        os.fchmod(fd, mode)
        os.fchown(fd, uid, gid)
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        try:
            existing = path.lstat()
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise Incident('installer target is not a regular file')
        if existing is not None and path.read_bytes() == data and existing.st_mode & 0o777 == mode \
                and existing.st_uid == uid and existing.st_gid == gid:
            os.unlink(temporary)
            return False
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return True
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

class ArtifactRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme != 'https' or parsed.hostname not in {
            'github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com'
        } or parsed.username or parsed.password:
            raise Incident('OpenBao artifact redirect left approved HTTPS hosts')
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def download(url, expected, project='openbao/openbao'):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or parsed.hostname != 'github.com' or parsed.username or parsed.password \
            or not parsed.path.startswith('/' + project + '/releases/download/') or parsed.query or parsed.fragment:
        raise Incident('OpenBao artifact URL is not approved')
    opener = urllib.request.build_opener(ArtifactRedirect(), urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    deadline = time.monotonic() + 120
    data = bytearray()
    digest = hashlib.sha256()
    try:
        with opener.open(url, timeout=15) as response:
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                data.extend(chunk)
                digest.update(chunk)
                if len(data) > MAX_ARCHIVE or time.monotonic() > deadline:
                    raise Incident('OpenBao archive exceeded size or time limit')
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException):
        raise Incident('OpenBao archive download failed')
    if digest.hexdigest() != expected:
        raise Incident('OpenBao archive checksum mismatch')
    return data

def extract_bao(data):
    with tempfile.TemporaryFile() as archive:
        archive.write(data)
        archive.seek(0)
        try:
            with tarfile.open(fileobj=archive, mode='r:gz') as package:
                selected = None
                for index, member in enumerate(package):
                    if index > 256:
                        raise Incident('OpenBao archive contains too many entries')
                    if member.name in ('bao', './bao'):
                        if selected is not None or not member.isfile() or member.size <= 0 or member.size > 256 * 1024 * 1024:
                            raise Incident('OpenBao archive has an invalid executable member')
                        selected = member
                if selected is None:
                    raise Incident('OpenBao archive has no bao executable')
                source = package.extractfile(selected)
                if source is None:
                    raise Incident('OpenBao executable is unavailable')
                with source:
                    binary = source.read(selected.size + 1)
                if len(binary) != selected.size:
                    raise Incident('OpenBao executable size mismatch')
                return binary
        except tarfile.TarError:
            raise Incident('OpenBao archive is invalid')

def validate(request):
    required = {'artifact_url', 'sha256', 'address', 'management_cidr', 'node_id',
                'endpoint_host', 'ca_cert_pem', 'server_cert_pem', 'server_key_pem',
                'loki_host', 'loki_ca_cert_pem', 'alloy_artifact_url', 'alloy_sha256',
                'alloy_config', 'audit_shipper_unit', 'raft_peers', 'seal'}
    if not isinstance(request, dict) or request.get('seal') not in ('shamir', 'transit'):
        raise Incident('invalid installer request')
    optional = set()
    if request['seal'] == 'transit':
        required |= {'transit_address', 'transit_mount', 'transit_key', 'transit_token'}
        optional = {'transit_ca_cert_pem'}
    if not required <= set(request) or set(request) - required - optional:
        raise Incident('invalid installer request')
    if any(not isinstance(value, str) or (not value and key != 'raft_peers') or '\x00' in value
           for key, value in request.items()):
        raise Incident('invalid installer field')
    if request['seal'] == 'transit':
        try:
            transit = urllib.parse.urlsplit(request['transit_address'])
            port = transit.port
        except ValueError:
            raise Incident('invalid Transit address')
        if transit.scheme != 'https' or not transit.hostname or transit.username or transit.password \
                or port == 0 or transit.query or transit.fragment or transit.path not in ('', '/'):
            raise Incident('invalid Transit address')
        for key in ('transit_mount', 'transit_key'):
            if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', request[key]):
                raise Incident('invalid Transit mount or key')
        if 'transit_ca_cert_pem' in request:
            if 'PRIVATE KEY' in request['transit_ca_cert_pem']:
                raise Incident('invalid Transit CA')
            try:
                ssl.create_default_context(cadata=request['transit_ca_cert_pem'])
            except ssl.SSLError:
                raise Incident('invalid Transit CA')
    if not re.fullmatch(r'[0-9a-fA-F]{64}', request['sha256']):
        raise Incident('invalid archive checksum')
    if not re.fullmatch(r'[0-9a-fA-F]{64}', request['alloy_sha256']):
        raise Incident('invalid Alloy checksum')
    if len(request['loki_host']) > 253 or not all(
            re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
            for part in request['loki_host'].split('.')):
        raise Incident('invalid Loki host')
    if '-----BEGIN CERTIFICATE-----' not in request['loki_ca_cert_pem'] or 'PRIVATE KEY' in request['loki_ca_cert_pem']:
        raise Incident('invalid Loki CA')
    try:
        ssl.create_default_context(cadata=request['loki_ca_cert_pem'])
    except ssl.SSLError:
        raise Incident('invalid Loki trust bundle')
    if not re.fullmatch(r'[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?', request['node_id']):
        raise Incident('invalid Raft node id')
    try:
        address = ipaddress.ip_address(request['address'])
        network = ipaddress.ip_network(request['management_cidr'], strict=True)
    except ValueError:
        raise Incident('invalid management address or CIDR')
    if network.prefixlen == 0 or address.version != network.version or address not in network \
            or address.is_unspecified or address.is_loopback or address.is_multicast \
            or (address.version == 4 and network.prefixlen < 31
                and address in (network.network_address, network.broadcast_address)):
        raise Incident('OpenBao address is outside the usable management network')
    peers = request['raft_peers'].split(',') if request['raft_peers'] else []
    seen = set()
    for peer in peers:
        try:
            peer = ipaddress.ip_address(peer)
        except ValueError:
            raise Incident('invalid Raft peer')
        if peer.version != network.version or peer not in network or peer == address or peer in seen \
                or peer.is_unspecified or peer.is_loopback or peer.is_multicast \
                or (peer.version == 4 and network.prefixlen < 31
                    and peer in (network.network_address, network.broadcast_address)):
            raise Incident('Raft peer is outside the usable management network or duplicated')
        seen.add(peer)
    try:
        host_address = ipaddress.ip_address(request['endpoint_host'])
    except ValueError:
        if len(request['endpoint_host']) > 253 or not all(
            re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
            for part in request['endpoint_host'].split('.')
        ):
            raise Incident('invalid endpoint host')
    else:
        if host_address != address:
            raise Incident('endpoint IP does not match listener')
    if '-----BEGIN CERTIFICATE-----' not in request['ca_cert_pem'] \
            or 'PRIVATE KEY' in request['ca_cert_pem'] \
            or '-----BEGIN CERTIFICATE-----' not in request['server_cert_pem'] \
            or '-----BEGIN' not in request['server_key_pem']:
        raise Incident('TLS certificate material is incomplete')
    return address, network

def config_files(request, address, network):
    rendered = str(address)
    api = f'https://[{rendered}]:8200' if address.version == 6 else f'https://{rendered}:8200'
    cluster = f'https://[{rendered}]:8201' if address.version == 6 else f'https://{rendered}:8201'
    listen = f'[{rendered}]:8200' if address.version == 6 else f'{rendered}:8200'
    cluster_listen = f'[{rendered}]:8201' if address.version == 6 else f'{rendered}:8201'
    retry_join = ''
    for peer in request['raft_peers'].split(',') if request['raft_peers'] else []:
        ip = ipaddress.ip_address(peer)
        leader = f'https://[{ip}]:8200' if ip.version == 6 else f'https://{ip}:8200'
        retry_join += '  retry_join {\n    leader_api_addr = ' + json.dumps(leader) + '\n' \
                      '    leader_ca_cert_file = "/etc/openbao/tls/ca.crt"\n  }\n'
    hcl = f'''ui = true
disable_mlock = true
api_addr = {json.dumps(api)}
cluster_addr = {json.dumps(cluster)}

storage "raft" {{
  path = "/var/lib/openbao/raft"
  node_id = {json.dumps(request['node_id'])}
{retry_join}}}

listener "tcp" {{
  address = {json.dumps(listen)}
  cluster_address = {json.dumps(cluster_listen)}
  tls_disable = false
  tls_min_version = "tls12"
  tls_cert_file = "/etc/openbao/tls/server.crt"
  tls_key_file = "/etc/openbao/tls/server.key"
}}

telemetry {{
  disable_hostname = true
}}
'''
    if request['seal'] == 'transit':
        hcl += '\nseal "transit" {\n' \
               '  address = ' + json.dumps(request['transit_address']) + '\n' \
               '  key_name = ' + json.dumps(request['transit_key']) + '\n' \
               '  mount_path = ' + json.dumps(request['transit_mount'] + '/') + '\n' \
               '  disable_renewal = "false"\n'
        if 'transit_ca_cert_pem' in request:
            hcl += '  tls_ca_cert = "/etc/openbao/tls/transit-ca.crt"\n'
        hcl += '}\n'
    source = 'ip' if network.version == 4 else 'ip6'
    firewall = f'''table inet xenkeep-openbao {{
  chain input {{
    type filter hook input priority -5; policy accept;
    {source} saddr {network} tcp dport {{ 8200, 8201 }} accept
    tcp dport {{ 8200, 8201 }} drop
  }}
}}
'''
    firewall_script = '''#!/usr/bin/python3
import os, subprocess, tempfile
rules = open('/etc/openbao/nftables.conf', 'rb').read()
exists = subprocess.run(['/usr/sbin/nft', 'list', 'table', 'inet', 'xenkeep-openbao'],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
if exists:
    rules = b'delete table inet xenkeep-openbao\\n' + rules
fd, path = tempfile.mkstemp(prefix='xenkeep-nft-', dir='/run')
try:
    with os.fdopen(fd, 'wb') as output:
        output.write(rules)
        output.flush()
        os.fsync(output.fileno())
    subprocess.run(['/usr/sbin/nft', '-f', path], stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
finally:
    if os.path.exists(path): os.unlink(path)
'''
    firewall_unit = '''[Unit]
Description=Management-only OpenBao ingress firewall
Before=openbao.service
After=local-fs.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/xenkeep-openbao-firewall
RemainAfterExit=true
UMask=0077
[Install]
WantedBy=multi-user.target
'''
    service = '''[Unit]
Description=OpenBao TLS Raft server
Wants=network-online.target
Requires=xenkeep-openbao-firewall.service
After=network-online.target xenkeep-openbao-firewall.service
ConditionPathExists=/etc/openbao/tls/server.key
ConditionPathExists=/etc/openbao/tls/server.crt
[Service]
Type=notify
User=openbao
Group=openbao
ExecStart=/usr/local/bin/bao server -config=/etc/openbao/openbao.hcl
ExecReload=/bin/kill -HUP $MAINPID
KillSignal=SIGINT
TimeoutStopSec=90
Restart=on-failure
RestartSec=5
StateDirectory=openbao
StateDirectoryMode=0700
UMask=0077
LimitNOFILE=65536
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
LockPersonality=true
IPAddressDeny=any
IPAddressAllow=localhost
IPAddressAllow=''' + str(network) + '''
ReadWritePaths=/var/lib/openbao /var/log/openbao
[Install]
WantedBy=multi-user.target
'''
    if request['seal'] == 'transit':
        transit = urllib.parse.urlsplit(request['transit_address'])
        try:
            addresses = {str(ipaddress.ip_address(item[4][0])) for item in
                         socket.getaddrinfo(transit.hostname, transit.port or 443, type=socket.SOCK_STREAM)}
        except (OSError, ValueError):
            raise Incident('cannot resolve Transit service address')
        if not addresses:
            raise Incident('Transit service resolved no addresses')
        service = service.replace('[Install]\n', ''.join(
            'IPAddressAllow=' + ip + '\n' for ip in sorted(addresses)) + '[Install]\n')
    return hcl.encode(), firewall.encode(), firewall_script.encode(), firewall_unit.encode(), service.encode()

def check_tls(request, address):
    with tempfile.TemporaryDirectory(prefix='xenkeep-tls-') as directory:
        ca = pathlib.Path(directory) / 'ca.crt'
        cert = pathlib.Path(directory) / 'server.crt'
        key = pathlib.Path(directory) / 'server.key'
        ca.write_text(request['ca_cert_pem'])
        cert.write_text(request['server_cert_pem'])
        key.write_text(request['server_key_pem'])
        ca.chmod(0o600); cert.chmod(0o600); key.chmod(0o600)
        run(['/usr/bin/openssl', 'verify', '-CAfile', str(ca), '-verify_ip', str(address), str(cert)])
        try:
            ipaddress.ip_address(request['endpoint_host'])
        except ValueError:
            run(['/usr/bin/openssl', 'verify', '-CAfile', str(ca), '-verify_hostname', request['endpoint_host'], str(cert)])
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert), str(key))
        except (OSError, ssl.SSLError):
            raise Incident('OpenBao server certificate and private key do not match')

def prepare_audit_spool(path, gid):
    path = pathlib.Path(path)
    parent = path.parent
    if parent.is_symlink():
        raise Incident('unsafe audit spool directory')
    parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chown(parent, 0, gid)
    os.chmod(parent, 0o750)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o660)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise Incident('unsafe audit spool')
        os.fchown(fd, 0, gid)
        os.fchmod(fd, 0o660)
        os.fsync(fd)
    finally:
        os.close(fd)

def install_audit_shipper(request):
    assets = pathlib.Path('/usr/local/libexec/xenkeep-assets')
    assets.mkdir(mode=0o755, parents=True, exist_ok=True)
    if assets.is_symlink():
        raise Incident('untrusted audit shipper asset directory')
    atomic(assets / 'alloy.conf', request['alloy_config'].encode(), 0o644)
    atomic(assets / 'audit-shipper.service', request['audit_shipper_unit'].encode(), 0o644)
    data = download(request['alloy_artifact_url'], request['alloy_sha256'], 'grafana/alloy')
    with tempfile.TemporaryFile() as archive:
        archive.write(data)
        archive.seek(0)
        with zipfile.ZipFile(archive) as package:
            members = package.infolist()
            selected = [entry for entry in members if entry.filename == 'alloy-linux-amd64']
            if len(members) > 256 or len(selected) != 1 or not 0 < selected[0].file_size <= MAX_ARCHIVE:
                raise Incident('invalid Alloy archive')
            binary = package.read(selected[0])
    atomic('/opt/xenkeep/alloy/alloy-linux-amd64', binary, 0o755)
    atomic('/etc/xenkeep/audit-ca.crt', request['loki_ca_cert_pem'].encode(), 0o644)
    atomic('/etc/xenkeep/audit-alloy.conf', (assets / 'alloy.conf').read_bytes(), 0o644)
    atomic('/etc/xenkeep/audit-shipper.env',
           ('XENKEEP_LOKI_URL=https://' + request['loki_host'] + '/loki/api/v1/push\n').encode(), 0o600)
    atomic('/etc/systemd/system/audit-shipper.service', (assets / 'audit-shipper.service').read_bytes(), 0o644)
    run(['/usr/bin/systemctl', 'daemon-reload'])
    run(['/usr/bin/systemctl', 'enable', '--now', 'audit-shipper.service'])

def install(request, address, network):
    data = download(request['artifact_url'], request['sha256'])
    binary = extract_bao(data)
    check_tls(request, address)
    ca_path = pathlib.Path('/etc/openbao/tls/ca.crt')
    try:
        ca_metadata = ca_path.lstat()
    except FileNotFoundError:
        ca_metadata = None
    if ca_metadata is not None and (not stat.S_ISREG(ca_metadata.st_mode) or ca_path.read_bytes() != request['ca_cert_pem'].encode()):
        raise Incident('installed OpenBao CA changed; explicit trust rotation is required', 3)
    try:
        openbao_uid = pwd.getpwnam('openbao').pw_uid
        openbao_gid = grp.getgrnam('openbao').gr_gid
    except KeyError:
        run(['/usr/sbin/useradd', '--system', '--user-group', '--home-dir', '/var/lib/openbao',
             '--shell', '/usr/sbin/nologin', 'openbao'])
        openbao_uid = pwd.getpwnam('openbao').pw_uid
        openbao_gid = grp.getgrnam('openbao').gr_gid
    os.makedirs('/etc/openbao/tls', mode=0o700, exist_ok=True)
    os.makedirs('/var/lib/openbao/raft', mode=0o700, exist_ok=True)
    os.chown('/etc/openbao', 0, openbao_gid)
    os.chmod('/etc/openbao', 0o750)
    os.chown('/etc/openbao/tls', 0, openbao_gid)
    os.chown('/var/lib/openbao', openbao_uid, openbao_gid)
    os.chown('/var/lib/openbao/raft', openbao_uid, openbao_gid)
    os.chmod('/etc/openbao/tls', 0o750)
    os.chmod('/var/lib/openbao/raft', 0o700)
    prepare_audit_spool('/var/log/openbao/audit.json', openbao_gid)
    hcl, firewall, firewall_script, firewall_unit, service = config_files(request, address, network)
    write_system = any([
        atomic('/etc/openbao/tls/ca.crt', request['ca_cert_pem'].encode(), 0o644),
        atomic('/etc/openbao/tls/server.crt', request['server_cert_pem'].encode(), 0o644),
        atomic('/etc/openbao/tls/server.key', request['server_key_pem'].encode(), 0o640, 0, openbao_gid),
        atomic('/etc/openbao/openbao.hcl', hcl, 0o640, 0, openbao_gid),
    ])
    firewall_changed = atomic('/etc/openbao/nftables.conf', firewall, 0o600)
    unit_changed = atomic('/usr/local/sbin/xenkeep-openbao-firewall', firewall_script, 0o755)
    unit_changed = atomic('/etc/systemd/system/xenkeep-openbao-firewall.service', firewall_unit, 0o644) or unit_changed
    service_changed = atomic('/etc/systemd/system/openbao.service', service, 0o644)
    if request['seal'] == 'transit':
        if 'transit_ca_cert_pem' in request:
            write_system = atomic('/etc/openbao/tls/transit-ca.crt',
                                  request['transit_ca_cert_pem'].encode(), 0o644) or write_system
        credentials = pathlib.Path('/etc/openbao/credentials')
        if credentials.is_symlink():
            raise Incident('unsafe Transit credential directory')
        credentials.mkdir(mode=0o700, exist_ok=True)
        os.chown(credentials, 0, 0)
        os.chmod(credentials, 0o700)
        write_system = atomic(credentials / 'transit-token', request['transit_token'].encode(), 0o600) or write_system
        override = '''[Service]
LoadCredential=transit-token:/etc/openbao/credentials/transit-token
ExecStart=
ExecStart=/bin/sh -ec 'BAO_TOKEN="$$(cat "$$CREDENTIALS_DIRECTORY/transit-token")"; test -n "$$BAO_TOKEN"; VAULT_TOKEN="$$BAO_TOKEN"; export BAO_TOKEN VAULT_TOKEN; exec /usr/local/bin/bao server -config=/etc/openbao/openbao.hcl'
'''
        service_changed = atomic('/etc/systemd/system/openbao.service.d/transit.conf',
                                 override.encode(), 0o644) or service_changed
    binary_changed = atomic('/usr/local/bin/bao', binary, 0o755)
    if not shutil.which('nft'):
        raise Incident('nftables is not installed; ingress firewall is mandatory', 1)
    run(['/usr/bin/systemctl', 'daemon-reload'])
    firewall_active = subprocess.run(
        ['/usr/bin/systemctl', 'is-active', '--quiet', 'xenkeep-openbao-firewall.service'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ).returncode == 0
    run(['/usr/bin/systemctl', 'enable', 'xenkeep-openbao-firewall.service'])
    if firewall_changed or unit_changed or not firewall_active:
        run(['/usr/bin/systemctl', 'restart' if firewall_active else 'start', 'xenkeep-openbao-firewall.service'])
    active = subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet', 'openbao.service'],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    run(['/usr/bin/systemctl', 'enable', 'openbao.service'])
    if service_changed or write_system or binary_changed or not active:
        run(['/usr/bin/systemctl', 'restart' if active else 'start', 'openbao.service'])
    if subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet', 'openbao.service'],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
        raise Incident('OpenBao service did not become active', 1)
    # Shipment failures never stop, disable or reconfigure local audit.
    install_audit_shipper(request)

def main():
    if os.geteuid() != 0 or len(sys.argv) != 1:
        raise Incident('OpenBao installer requires its restricted root entry point')
    raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
    if len(raw) > MAX_REQUEST:
        raise Incident('installer request exceeded size limit')
    request = json.loads(raw, object_pairs_hook=unique)
    address, network = validate(request)
    install(request, address, network)
    print(json.dumps({'installed': True}))

try:
    main()
except Incident as error:
    print('xenkeep openbao installer: ' + str(error), file=sys.stderr)
    sys.exit(error.code)
except (OSError, ValueError, KeyError, TypeError, ssl.SSLError, subprocess.SubprocessError,
        urllib.error.URLError, tarfile.TarError, zipfile.BadZipFile, http.client.HTTPException):
    print('xenkeep openbao installer failed; inspect protected service state', file=sys.stderr)
    sys.exit(1)
PY
