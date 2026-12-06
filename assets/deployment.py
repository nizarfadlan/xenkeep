#!/usr/bin/python3
"""Root-only deployment helpers. Secrets remain in Agent-owned files or /run."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import ssl
import stat
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile

ASSETS = Path(__file__).resolve().parent
PREFIX = Path('/opt/xenkeep')

class Incident(Exception):
    pass

def run(args, *, data=None, timeout=180, user=None, env=None, cwd=None):
    import signal
    if user:
        args = ['/usr/sbin/runuser', '-u', user, '--'] + list(args)
    try:
        with subprocess.Popen(args, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              env=env, cwd=cwd, start_new_session=True) as process:
            try:
                process.communicate(input=data, timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise Incident('deployment command deadline exceeded') from None
            if process.returncode != 0:
                raise Incident('deployment command failed: ' + Path(args[0]).name)
    except OSError:
        raise Incident('deployment command could not start: ' + Path(args[0]).name) from None

def trusted(path, secret=False):
    path = Path(path)
    for item in [path, *path.parents]:
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Incident('deployment input must be root-owned and not writable by others')
    if not path.is_file() or (secret and path.stat().st_mode & 0o007):
        raise Incident('missing or unsafe service credential file')
    return path

def atomic(path, content, mode=0o644, user='root'):
    path = Path(path)
    owner = pwd.getpwnam(user)
    path.parent.mkdir(parents=True, exist_ok=True)
    for parent in [path.parent, *path.parent.parents]:
        info = parent.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid not in (0, owner.pw_uid) or info.st_mode & 0o022:
            raise Incident('unsafe installation directory')
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise Incident('unsafe installation target')
    content = content.encode() if isinstance(content, str) else content
    owner = pwd.getpwnam(user)
    fd, temporary = tempfile.mkstemp(prefix='.xenkeep-', dir=path.parent)
    try:
        os.fchmod(fd, mode)
        os.fchown(fd, owner.pw_uid, owner.pw_gid)
        with os.fdopen(fd, 'wb') as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def account(name):
    try:
        record = pwd.getpwnam(name)
        if record.pw_uid == 0 or record.pw_shell not in ('/usr/sbin/nologin', '/bin/false'):
            raise Incident('existing service account is unsafe')
    except KeyError:
        run(['/usr/sbin/useradd', '--system', '--home-dir', '/nonexistent', '--no-create-home',
             '--shell', '/usr/sbin/nologin', name])

def directory(path, user, mode=0o700):
    path = Path(path)
    if path.is_symlink():
        raise Incident('unsafe service directory')
    path.mkdir(parents=True, exist_ok=True)
    owner = pwd.getpwnam(user)
    os.chown(path, owner.pw_uid, owner.pw_gid)
    os.chmod(path, mode)

def request(kind):
    if os.geteuid() != 0 or len(os.sys.argv) != 1:
        raise Incident('installer requires root and structured stdin, without arguments')
    os.umask(0o077)
    raw = os.sys.stdin.buffer.read(65537)
    if len(raw) > 65536:
        raise Incident('installer request too large')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Incident('duplicate installer field')
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise Incident('installer request must be an object')
    common = {'host', 'address', 'management_cidr'}
    extras = {'operation', 'login_cidrs', 'access_config'} if kind == 'idp' else {'keycloak_host', 'realm', 'groups'}
    if kind == 'idp' and value.get('operation') == 'complete-bootstrap':
        extras |= {'replacement_verified', 'break_glass_verified', 'recovery_custody_verified'}
    if set(value) != common | extras:
        raise Incident('unexpected or missing installer fields')
    for key in ['host'] + (['keycloak_host', 'realm'] if kind == 'obs' else []):
        if not isinstance(value[key], str) or len(value[key]) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in value[key].split('.')):
            raise Incident('invalid host or realm')
    address = ipaddress.ip_address(value['address'])
    network = ipaddress.ip_network(value['management_cidr'], strict=True)
    if address not in network or network.prefixlen == 0 or address.is_loopback or address.is_unspecified or address.is_multicast:
        raise Incident('invalid management network')
    if kind == 'idp':
        access_config = value['access_config']
        if not isinstance(access_config, str) or not access_config.strip() or len(access_config) > 65536 or '\x00' in access_config:
            raise Incident('invalid server-side reconciliation configuration')
        if value['operation'] not in ('install', 'complete-bootstrap') or not isinstance(value['login_cidrs'], list) or not value['login_cidrs']:
            raise Incident('invalid identity operation or login networks')
        value['login_cidrs'] = [str(ipaddress.ip_network(cidr, strict=True)) for cidr in value['login_cidrs']]
    else:
        if set(value['groups']) != {'admin', 'operator', 'viewer'} or any(
            not isinstance(group, str) or not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', group) for group in value['groups'].values()
        ) or len(set(value['groups'].values())) != 3:
            raise Incident('invalid Grafana group mapping')
    for source in ASSETS.iterdir():
        if source.is_file():
            trusted(source)
    lock = open('/run/xenkeep-' + kind + '-install.lock', 'a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return value, lock

def ip_literal(value):
    address = ipaddress.ip_address(value)
    return f'[{address}]' if address.version == 6 else str(address)

def pins(names):
    # Accept only the reviewed flat component subset, not caller-supplied artifact hashes.
    lock_path = ASSETS / 'versions.lock.yaml'
    if not lock_path.exists():
        lock_path = ASSETS.parent / 'versions.lock.yaml'
    text = trusted(lock_path).read_text()
    if '\nplatform: linux-amd64\n' not in '\n' + text or os.uname().machine != 'x86_64':
        raise Incident('only pinned linux-amd64 artifacts are supported')
    result = {}
    for name in names:
        block = re.search(r'^  ' + re.escape(name) + r':\n((?:    .*\n|\n)*)', text, re.M)
        if not block:
            raise Incident('missing artifact pin: ' + name + ' (version, artifact, sha256)')
        fields = {}
        for field in ('version', 'artifact', 'sha256'):
            matches = re.findall(r'^    ' + field + r': (.+)$', block[1], re.M)
            if len(matches) != 1:
                raise Incident('missing or duplicate artifact pin: ' + name + '.' + field)
            fields[field] = matches[0].strip('"\'')
        if not re.fullmatch(r'\d+(?:\.\d+){1,3}(?:\+\d+)?', fields['version']) or not re.fullmatch(r'[a-f0-9]{64}', fields['sha256']):
            raise Incident('unresolved artifact pin: ' + name)
        url = urllib.parse.urlsplit(fields['artifact'])
        if url.scheme != 'https' or url.hostname not in {'github.com', 'ftp.postgresql.org'} or url.username or url.password or url.query or url.fragment:
            raise Incident('unapproved artifact origin: ' + name)
        result[name] = fields
    return result

class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urllib.parse.urlsplit(newurl)
        if url.scheme != 'https' or url.hostname not in {'github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com', 'ftp.postgresql.org'} or url.username or url.password:
            raise Incident('artifact redirect left approved HTTPS hosts')
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def fetch(pin, path):
    opener = urllib.request.build_opener(Redirect(), urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    digest = hashlib.sha256()
    size = 0
    deadline = time.monotonic() + 300
    with opener.open(pin['artifact'], timeout=20) as response, open(path, 'xb') as output:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > 1024 * 1024 * 1024 or time.monotonic() > deadline:
                raise Incident('artifact exceeds download bound')
            digest.update(chunk)
            output.write(chunk)
    if digest.hexdigest() != pin['sha256']:
        raise Incident('artifact SHA256 mismatch')

def unpack(path, target):
    target.mkdir()
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            if len(archive.infolist()) > 100000 or sum(item.file_size for item in archive.infolist()) > 4 * 1024**3:
                raise Incident('archive exceeds extraction bound')
            for item in archive.infolist():
                if item.is_dir():
                    continue
                destination = target / item.filename
                if not destination.resolve().is_relative_to(target.resolve()):
                    raise Incident('unsafe archive member')
                destination.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(item) as source, open(destination, 'xb') as output:
                    shutil.copyfileobj(source, output)
                destination.chmod(0o755)
    else:
        with tarfile.open(path) as archive:
            members = archive.getmembers()
            if len(members) > 100000 or sum(item.size for item in members) > 4 * 1024**3:
                raise Incident('archive exceeds extraction bound')
            archive.extractall(target, filter='data')

def install_tree(name, pin, stage):
    destination = PREFIX / (name + '-' + pin['version'])
    archive = stage / (name + '.archive')
    fetch(pin, archive)
    extracted = stage / (name + '.tree')
    if name == 'grafana':
        extracted.mkdir()
        run(['/usr/bin/dpkg-deb', '-x', str(archive), str(extracted)])
        root = extracted / 'usr/share/grafana'
    else:
        unpack(archive, extracted)
        children = list(extracted.iterdir())
        root = children[0] if len(children) == 1 and children[0].is_dir() else extracted
    if destination.exists():
        if destination.is_symlink() or not destination.is_dir() or (destination / '.artifact-sha256').read_text() != pin['sha256']:
            raise Incident('installed artifact does not match reviewed version')
        return destination
    PREFIX.mkdir(parents=True, exist_ok=True)
    pending = Path(tempfile.mkdtemp(prefix='.' + name + '-', dir=PREFIX))
    try:
        shutil.copytree(root, pending / 'tree', symlinks=True)
        atomic(pending / 'tree/.artifact-sha256', pin['sha256'])
        os.rename(pending / 'tree', destination)
    finally:
        shutil.rmtree(pending)
    return destination

def unit(name):
    atomic('/etc/systemd/system/' + name, trusted(ASSETS / name).read_bytes())

def enable(names):
    run(['/usr/bin/systemctl', 'daemon-reload'])
    for name in names:
        run(['/usr/bin/systemctl', 'enable', name])
        run(['/usr/bin/systemctl', 'restart', name])
        run(['/usr/bin/systemctl', 'is-active', '--quiet', name])

def tls():
    for name in ('server.crt', 'server.key', 'ca.crt'):
        trusted('/etc/xenkeep/tls/' + name, secret=name == 'server.key')

def ready(url, extra=()):
    deadline = time.monotonic() + 120
    while True:
        try:
            run(['/usr/bin/curl', '--fail', '--silent', '--max-time', '5', *extra, url], timeout=10)
            return
        except Incident:
            if time.monotonic() >= deadline:
                raise Incident('service readiness deadline exceeded') from None
            time.sleep(1)

def main(entry):
    try:
        entry()
        print('{"ready":true}')
    except Exception as error:
        # Subprocess output and request values can contain secrets; never print them.
        message = str(error) if isinstance(error, Incident) else 'deployment failed; inspect protected service state'
        print(json.dumps({'ready': False, 'error': message}))
        raise SystemExit(1) from None
