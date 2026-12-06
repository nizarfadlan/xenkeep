#!/bin/sh
# No shell-expanded configuration, token argv, environment secrets, or unwrap retries.
exec /usr/bin/python3 - "$@" <<'PY'
import datetime
import fcntl
import hashlib
import http.client
import json
import os
import pathlib
import re
import ssl
import subprocess
import sys
import tempfile
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = pathlib.Path('/var/lib/xenkeep')
CONFIG = pathlib.Path('/etc/xenkeep/guest.json')
MAX_BODY = 1024 * 1024

class Incident(Exception):
    pass

def fail(message):
    raise Incident(message)

def atomic(path, data):
    fd, name = tempfile.mkstemp(prefix='.enroll-', dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as target:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        fail('backend redirect refused')

def request(cfg, path, token, body=None):
    # Fixed v1 APIs, verified TLS, finite deadlines and bounded response. Never print backend bodies.
    url = cfg['backend_addr'].rstrip('/') + '/v1/' + path
    context = ssl.create_default_context(cafile='/etc/xenkeep/backend-ca.pem')
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context),
                                        urllib.request.ProxyHandler({}))
    headers = {'Content-Type': 'application/json'}
    if token is not None:
        headers['X-Vault-Token'] = token
    request_body = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=request_body, headers=headers)
    try:
        with opener.open(req, timeout=15) as response:
            raw = response.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                fail('backend response exceeded size limit')
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as error:
        # Status is safe; the response, URL and token-bearing request are not.
        if error.code == 403:
            fail('backend authorization denied; inspect enrollment custody')
        if error.code == 503:
            fail('backend sealed or unavailable; retain guest credentials')
        fail('backend request rejected with HTTP ' + str(error.code))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, http.client.HTTPException):
        fail('backend request failed; do not replay an ambiguous unwrap')

def nonempty(value):
    return isinstance(value, str) and bool(value) and not any(c in value for c in '\r\n\x00')

def validate_lookup(data, expected):
    if data.get('creation_path') != expected:
        fail('wrapping creation path mismatch; request new enrollment')
    ttl = data.get('creation_ttl')
    if not isinstance(ttl, (int, float)) or isinstance(ttl, bool) or ttl <= 0 or ttl > 600:
        fail('wrapping TTL invalid; request new enrollment')
    try:
        created = datetime.datetime.fromisoformat(data['creation_time'].replace('Z', '+00:00'))
        age = (datetime.datetime.now(datetime.timezone.utc) - created).total_seconds()
    except (KeyError, TypeError, ValueError):
        fail('wrapping creation time invalid; request new enrollment')
    if age < -30 or age >= ttl:
        fail('wrapping token expired; request new enrollment')

def validate_secret(data):
    if not nonempty(data.get('secret_id')) or not nonempty(data.get('secret_id_accessor')):
        fail('unwrap returned no machine credential; request new enrollment')
    # The wrapper is single-use, the retained machine credential intentionally is not.
    if any(type(data.get(key)) is not int or data[key] != 0 for key in ('secret_id_num_uses', 'secret_id_ttl')):
        fail('machine SecretID is not reusable; request corrected enrollment')

def machine_role(cfg):
    parts = cfg['wrapping_creation_path'].split('/')
    if len(parts) != 5 or parts[:3] != ['auth', 'approle', 'role'] or parts[4] != 'secret-id':
        fail('machine role path invalid')
    role = parts[3]
    marker = role[3:] if role.startswith('vm-') else ''
    if len(marker) != 64 or any(c not in '0123456789abcdef' for c in marker):
        fail('machine role identity invalid')
    return role

def machine_token(cfg, token, role):
    own = request(cfg, 'auth/token/lookup-self', token).get('data', {})
    if own.get('meta', {}).get('role_name') != role or role not in own.get('policies', []):
        fail('machine token identity mismatch')
    accessor = own.get('accessor')
    if not nonempty(accessor):
        fail('machine token accessor unavailable')
    return accessor

def clear_rotation_stage():
    stage = BASE / 'rotation-secret.json'
    if stage.is_symlink():
        fail('staged machine credential is not a regular file')
    if stage.exists():
        if not stage.is_file():
            fail('staged machine credential is not a regular file')
        stage.unlink()
        directory = os.open(BASE, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

def rotate_secret_id(cfg, token, fields, old_token_accessor):
    request_id = fields.get('rotation_request')
    if not nonempty(request_id):
        return token, old_token_accessor, None
    if fields.get('rotation_ack') == request_id:
        clear_rotation_stage()
        return token, old_token_accessor, None
    if len(request_id) != 32 or any(c not in '0123456789abcdef' for c in request_id) or fields.get('rotation_phase') not in {'pending', 'staged'}:
        fail('machine credential rotation request invalid')
    role = machine_role(cfg)
    stage = BASE / 'rotation-secret.json'
    if stage.is_symlink():
        fail('staged machine credential is not a regular file')
    if stage.exists():
        data = json.loads(stage.read_bytes())
    else:
        wrapper = fields.get('rotation_wrapper_token')
        if not nonempty(wrapper):
            fail('rotation wrapper missing; retain the existing credential')
        lookup = request(cfg, 'sys/wrapping/lookup', wrapper, {}).get('data', {})
        validate_lookup(lookup, cfg['wrapping_creation_path'])
        attempted = BASE / ('rotation-' + request_id + '-attempted')
        try:
            with attempted.open('xb') as marker:
                marker.write(b'Unwrap attempted; do not reuse this wrapper.\n')
                marker.flush()
                os.fsync(marker.fileno())
        except FileExistsError:
            fail('rotation unwrap was already attempted; retain the old credential and investigate')
        directory = os.open(BASE, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        response = request(cfg, 'sys/wrapping/unwrap', wrapper, {})
        data = response.get('data', {})
        validate_secret(data)
        atomic(stage, json.dumps({'secret_id': data['secret_id'], 'secret_id_accessor': data['secret_id_accessor']}).encode())
    validate_secret(data)
    secret_id = data['secret_id']
    secret_accessor = data['secret_id_accessor']
    state_response = request(cfg, cfg['ledger_path'], token).get('data', {})
    state_fields = state_response.get('data', {})
    if state_fields.get('phase') != 'active' or state_fields.get('rotation_request') != request_id:
        fail('machine rotation changed during unwrap; retain the existing credential')
    if state_fields.get('rotation_phase') == 'pending':
        state_fields.update({'rotation_phase': 'staged', 'rotation_secret_id_accessor': secret_accessor, 'rotation_wrapper_token': ''})
        request(cfg, cfg['ledger_path'], token, {'options': {'cas': state_response.get('metadata', {}).get('version', 0)}, 'data': state_fields})
    elif state_fields.get('rotation_phase') != 'staged' or state_fields.get('rotation_secret_id_accessor') != secret_accessor:
        fail('machine rotation stage conflicts with backend state')
    login = request(cfg, 'auth/approle/login', None, {'role_id': (BASE / 'role-id').read_text().strip(), 'secret_id': secret_id})
    login_token = login.get('auth', {}).get('client_token')
    if not nonempty(login_token):
        fail('rotated machine credential login failed')
    machine_token(cfg, login_token, role)
    atomic(BASE / 'secret-id-accessor', secret_accessor.encode())
    atomic(BASE / 'secret-id', secret_id.encode())
    restarted = subprocess.run(['/usr/bin/systemctl', 'restart', 'xenkeep-agent.service'],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=30, check=False)
    if restarted.returncode != 0:
        fail('machine Agent restart failed; retain both revocation handles')
    deadline = time.monotonic() + 60
    new_token = None
    new_token_accessor = None
    while time.monotonic() < deadline:
        try:
            candidate = pathlib.Path('/run/xenkeep/token').read_text().strip()
            candidate_accessor = machine_token(cfg, candidate, role)
            if candidate_accessor != old_token_accessor:
                new_token, new_token_accessor = candidate, candidate_accessor
                break
        except (OSError, Incident):
            pass
        time.sleep(1)
    if new_token is None:
        fail('rotated Agent credential was not verified; retain old backend handles')
    return new_token, new_token_accessor, {
        'rotation_ack': request_id, 'rotation_phase': 'acknowledged',
        'rotation_secret_id_accessor': secret_accessor,
        'rotation_token_accessor': new_token_accessor, 'rotation_wrapper_token': '',
    }
class ArtifactRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme != 'https' or parsed.hostname not in {'github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com'} or parsed.username or parsed.password:
            fail('artifact redirect left approved HTTPS hosts')
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def install_agent(cfg):
    binary = pathlib.Path('/usr/local/bin/bao')
    stamp = BASE / 'agent-digest.json'
    expected = cfg['agent_archive_sha256'].lower()
    if binary.is_file() and stamp.is_file():
        known = json.loads(stamp.read_bytes())
        with binary.open('rb') as source:
            actual = hashlib.file_digest(source, 'sha256').hexdigest()
        if known.get('archive') == expected and known.get('binary') == actual:
            return
    opener = urllib.request.build_opener(ArtifactRedirect(), urllib.request.ProxyHandler({}),
                                        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    deadline = time.monotonic() + 120
    with tempfile.TemporaryFile(dir=BASE) as archive:
        digest = hashlib.sha256()
        total = 0
        with opener.open(cfg['agent_archive_url'], timeout=15) as response:
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > 128 * 1024 * 1024 or time.monotonic() > deadline:
                    fail('approved Agent archive exceeded size or time limit')
                digest.update(chunk)
                archive.write(chunk)
        if digest.hexdigest() != expected:
            fail('Agent archive failed its approved checksum')
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode='r:gz') as package:
            selected = None
            for index, member in enumerate(package):
                if index > 256:
                    fail('Agent archive contains too many entries')
                if member.name in ('bao', './bao'):
                    if selected is not None or not member.isfile() or member.size <= 0 or member.size > 256 * 1024 * 1024:
                        fail('Agent archive contains invalid executable')
                    selected = member
            if selected is None:
                fail('approved archive has no bao executable')
            source = package.extractfile(selected)
            if source is None:
                fail('approved Agent executable unavailable')
            fd, name = tempfile.mkstemp(prefix='.bao-', dir=binary.parent)
            try:
                with source, os.fdopen(fd, 'wb') as target:
                    os.fchmod(target.fileno(), 0o755)
                    digest = hashlib.sha256()
                    while True:
                        chunk = source.read(65536)
                        if not chunk:
                            break
                        digest.update(chunk)
                        target.write(chunk)
                    target.flush()
                    os.fsync(target.fileno())
                os.replace(name, binary)
                atomic(stamp, json.dumps({'archive': expected, 'binary': digest.hexdigest()}).encode())
            finally:
                if os.path.exists(name):
                    os.unlink(name)

def enroll(cfg):
    secret_file = BASE / 'secret-id'
    if secret_file.exists():
        if (BASE / 'wrapping-token').exists():
            fail('existing identity requires explicit verified rotation, not bootstrap overwrite')
        if secret_file.is_symlink() or secret_file.stat().st_mode & 0o777 != 0o600 or secret_file.stat().st_uid != os.geteuid() or not nonempty(secret_file.read_text()):
            fail('durable SecretID permissions invalid')
        return
    attempted = BASE / 'unwrap-attempted'
    if attempted.exists():
        fail('unwrap was already attempted; issue a replacement enrollment after investigation')
    wrapper = (BASE / 'wrapping-token').read_text().strip()
    if not nonempty(wrapper):
        fail('wrapping token missing; request new enrollment')
    lookup = request(cfg, 'sys/wrapping/lookup', wrapper, {})
    validate_lookup(lookup.get('data', {}), cfg['wrapping_creation_path'])
    # Commit before the one permitted POST. A timeout must require human recovery, never replay.
    with attempted.open('xb') as marker:
        marker.write(b'Unwrap attempted; do not reuse wrapping credential.\n')
        marker.flush()
        os.fsync(marker.fileno())
    directory = os.open(BASE, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    (BASE / 'wrapping-token').unlink()
    response = request(cfg, 'sys/wrapping/unwrap', wrapper, {})
    wrapper = None
    data = response.get('data', {})
    validate_secret(data)
    # Publish the SecretID last: its presence is the committed reboot-reauthentication marker.
    atomic(BASE / 'secret-id-accessor', data['secret_id_accessor'].encode())
    atomic(secret_file, data['secret_id'].encode())

def install_certificate():
    issuance = BASE / 'tls/issuance.json'
    if not issuance.exists():
        return
    data = json.loads(issuance.read_bytes())
    if not all(isinstance(data.get(key), str) and data[key].strip() and '\x00' not in data[key] for key in ('certificate', 'private_key', 'issuing_ca', 'serial_number')):
        fail('certificate response incomplete')
    atomic(BASE / 'tls/private-key.pem', data['private_key'].encode())
    atomic(BASE / 'tls/certificate.pem', (data['certificate'] + '\n' + data['issuing_ca']).encode())
    atomic(BASE / 'tls/ca.pem', data['issuing_ca'].encode())
    destination = pathlib.Path('/etc/xenkeep/tls')
    destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic(destination / 'server.key', data['private_key'].encode())
    atomic(destination / 'server.crt', (data['certificate'] + '\n' + data['issuing_ca']).encode())
    atomic(destination / 'ca.crt', data['issuing_ca'].encode())
    caddy = pathlib.Path('/etc/caddy/tls')
    if caddy.is_dir():
        import pwd
        owner = pwd.getpwnam('caddy')
        for source, target in [('server.key', 'server.key'), ('server.crt', 'server.crt'), ('ca.crt', 'ca.crt')]:
            atomic(caddy / target, (destination / source).read_bytes())
            os.chown(caddy / target, owner.pw_uid, owner.pw_gid)

def render_bootstrap():
    source = BASE / 'rendered/keycloak-bootstrap.json'
    target = pathlib.Path('/etc/keycloak/bootstrap.env')
    if pathlib.Path('/etc/keycloak/.bootstrap-complete').exists():
        target.unlink(missing_ok=True)
    elif source.exists():
        data = json.loads(source.read_bytes())
        if set(data) != {'username', 'password'} or not all(nonempty(data[key]) for key in data):
            fail('invalid Keycloak bootstrap credential')
        # Quoting follows systemd EnvironmentFile, not shell syntax.
        def quoted(value):
            return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic(target, ('KC_BOOTSTRAP_ADMIN_USERNAME=' + quoted(data['username']) + '\nKC_BOOTSTRAP_ADMIN_PASSWORD=' + quoted(data['password']) + '\n').encode())

def register(cfg):
    token_file = pathlib.Path('/run/xenkeep/token')
    if not token_file.exists():
        return
    token = token_file.read_text().strip()
    own = request(cfg, 'auth/token/lookup-self', token).get('data', {})
    accessor = own.get('accessor')
    if not nonempty(accessor):
        fail('Agent token accessor unavailable')
    path = cfg['ledger_path']
    current = request(cfg, path, token).get('data', {})
    version = current.get('metadata', {}).get('version', 0)
    fields = current.get('data', {})
    if fields.get('phase') != 'active':
        fail('machine ledger is not active; issuance registration refused')
    token, accessor, rotation_updates = rotate_secret_id(cfg, token, fields, accessor)
    if rotation_updates is not None:
        current = request(cfg, path, token).get('data', {})
        version = current.get('metadata', {}).get('version', 0)
        fields = current.get('data', {})
    secret_accessor = (BASE / 'secret-id-accessor').read_text().strip()
    serials = []
    issuance = BASE / 'tls/issuance.json'
    if issuance.exists():
        serial = json.loads(issuance.read_bytes()).get('serial_number')
        if not nonempty(serial) or any(c not in '0123456789abcdefABCDEF:' for c in serial):
            fail('issued certificate serial invalid')
        serials.append(serial.lower())
    # CAS preserves historical handles; never replace earlier active accessors or serials.
    incoming = {'secret_id:' + secret_accessor: 'issued', 'token:' + accessor: 'issued'}
    incoming.update({'certificate:' + serial: 'issued' for serial in serials})
    if rotation_updates is not None:
        incoming.update(rotation_updates)
    if all(fields.get(key) == value for key, value in incoming.items()):
        return
    fields.update(incoming)
    request(cfg, path, token, {'options': {'cas': version}, 'data': fields})
    if rotation_updates is not None:
        clear_rotation_stage()

def reload_units(cfg):
    # These names are reviewed here and in the Rust enum; configuration can only select them.
    allowed = {'keycloak.service', 'grafana-server.service', 'prometheus.service', 'loki.service', 'alloy.service', 'caddy.service'}
    services = set(cfg['reload_services']) | {'caddy.service'}
    if not services <= allowed:
        fail('unapproved service reload refused')
    unit = cfg.get('reload_unit')
    if unit is not None:
        if not isinstance(unit, str) or not re.fullmatch(r'[a-z0-9][a-z0-9_.@-]{0,246}\.service', unit):
            fail('unapproved service reload refused')
        services.add(unit)
    return services

def reload(cfg):
    for service in reload_units(cfg):
        loaded = subprocess.run(['/usr/bin/systemctl', 'show', '--property=LoadState', '--value', service],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=False)
        if loaded.returncode == 0 and loaded.stdout.strip() == b'not-found':
            continue
        result = subprocess.run(['/usr/bin/systemctl', 'reload-or-restart', service],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False)
        if result.returncode != 0:
            fail('allowlisted service reload failed')
def main():
    if os.geteuid() != 0:
        fail('guest enrollment requires root')
    os.umask(0o077)
    BASE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (BASE / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        cfg = json.loads(CONFIG.read_bytes())
        command = sys.argv[1] if len(sys.argv) == 2 else ''
        if command == 'install':
            install_agent(cfg)
            enroll(cfg)
        elif command == 'register':
            register(cfg)
        elif command == 'reload':
            install_certificate()
            render_bootstrap()
            register(cfg)
            reload(cfg)
        else:
            fail('unknown guest enrollment operation')

try:
    main()
except Incident as error:
    # Incident messages are selected locally, never copied from backend bodies or secret inputs.
    print('xenkeep: ' + str(error), file=sys.stderr)
    sys.exit(1)
except (OSError, ValueError, KeyError, TypeError, AttributeError, tarfile.TarError, http.client.HTTPException, subprocess.SubprocessError):
    # No exception repr/traceback: it may contain request headers, credential bytes or secret templates.
    print('xenkeep guest identity operation failed; inspect custody, trust, permissions and enrollment state', file=sys.stderr)
    sys.exit(1)
PY
