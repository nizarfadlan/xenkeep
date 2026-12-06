#!/bin/sh
# Privileged production invocation has no arguments; test harness supplies an isolated file.
exec python3 -c '
import fcntl, ipaddress, json, os, re, stat, sys, tempfile

def fail(code):
    print(json.dumps({"error": "conflict" if code == 3 else "invalid request"}), file=sys.stderr)
    raise SystemExit(code)

def name(value):
    if not isinstance(value, str) or len(value) > 253 or value != value.lower(): fail(4)
    if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in value.split(".")): fail(4)
    return value

def identity(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value): fail(4)
    return value

def record(value):
    if not isinstance(value, dict) or set(value) != {"fqdn", "address", "deployment", "vm_id"}: fail(4)
    fqdn(value["fqdn"]); identity(value["deployment"]); identity(value["vm_id"])
    if not isinstance(value["address"], str): fail(4)
    try: ip = ipaddress.ip_address(value["address"])
    except (ValueError, TypeError): fail(4)
    if network.prefixlen == 0 or ip.version != 4 or ip not in network or ip.is_unspecified or ip.is_multicast or ip.is_loopback or (network.prefixlen < 31 and ip in (network.network_address, network.broadcast_address)): fail(4)
    return dict(value, address=str(ip))
def fqdn(value):
    value = name(value)
    if value != zone and not value.endswith("." + zone): fail(4)
    return value


def unique(pairs):
    result = {}
    for k,v in pairs:
        if k in result: fail(4)
        result[k] = v
    return result

try:
    raw = sys.stdin.buffer.read(65537)
    if len(raw) > 65536: fail(4)
    request = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(request, dict): fail(4)
    op = request.get("operation")
    allowed = {"get": {"operation", "fqdn"}, "upsert": {"operation", "expected", "desired"}, "delete": {"operation", "expected"}}
    if op not in allowed or set(request) != allowed[op]: fail(4)
    if len(sys.argv) == 7 and sys.argv[1] == "--hosts-file" and sys.argv[3] == "--zone" and sys.argv[5] == "--cidr":
        path, zone, cidr = sys.argv[2], sys.argv[4], sys.argv[6]
    elif len(sys.argv) == 1:
        with open("/etc/xenkeep/bootstrap.json") as config: settings = json.load(config)
        path, zone, cidr = settings["hosts_file"], settings["zone"], settings["cidr"]
    else: fail(4)
    zone = name(zone)
    try: network = ipaddress.ip_network(cidr, strict=True)
    except (ValueError, TypeError): fail(4)
    if network.version != 4 or network.prefixlen == 0: fail(4)
    if not isinstance(path, str) or not path.startswith("/") or ".." in path.split("/"): fail(4)
    if os.path.islink(path) or os.path.islink(path + ".lock"): fail(4)
    expected = record(request["expected"]) if request.get("expected") is not None else None
    desired = record(request["desired"]) if op == "upsert" else None
    if op == "get": fqdn_value = fqdn(request["fqdn"])
    elif op == "upsert":
        fqdn_value = desired["fqdn"]
        if expected and (expected["fqdn"] != fqdn_value or expected["vm_id"] != desired["vm_id"] or expected["deployment"] != desired["deployment"]): fail(3)
    else:
        if expected is None: fail(4)
        fqdn_value = expected["fqdn"]
    # A stable sidecar lock survives atomic replacement of the hosts inode.
    fd = os.open(path + ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
            metadata = os.fstat(source.fileno())
            if not stat.S_ISREG(metadata.st_mode): fail(4)
            data = source.read()
        lines = data.splitlines(keepends=True)
        matches = []
        for index, line in enumerate(lines):
            text = line.decode("utf-8", errors="surrogateescape")
            content, _, comment = text.partition("#")
            fields = content.split()
            if len(fields) < 2 or fqdn_value not in [x.lower().rstrip(".") for x in fields[1:]]: continue
            tags = comment.split()
            if len(fields) != 2 or fields[1] != fqdn_value or len(tags) != 3 or tags[0] != "xenkeep": fail(3)
            try: current = record({"fqdn": fqdn_value, "address": fields[0], "deployment": tags[1], "vm_id": tags[2]})
            except SystemExit: fail(3)
            matches.append((index, current))
        if len(matches) > 1: fail(3)
        current = matches[0][1] if matches else None
        if op == "get":
            print(json.dumps({"record": current})); raise SystemExit(0)
        if op == "delete" and current is None:
            print(json.dumps({"record": None})); raise SystemExit(0)
        if current != expected: fail(3)
        if op == "upsert" and current == desired:
            print(json.dumps({"record": current})); raise SystemExit(0)
        replacement = ("{address}\t{fqdn}\t# xenkeep {deployment} {vm_id}\n".format(**desired).encode() if desired else b"")
        if matches:
            lines[matches[0][0]] = replacement
        else:
            if lines and not lines[-1].endswith(b"\n"): lines.append(b"\n")
            lines.append(replacement)
        temp_fd, temporary = tempfile.mkstemp(prefix=".xenkeep-", dir=os.path.dirname(path))
        try:
            with os.fdopen(temp_fd, "wb") as output:
                if os.geteuid() == 0: os.fchown(output.fileno(), metadata.st_uid, metadata.st_gid)
                os.fchmod(output.fileno(), stat.S_IMODE(metadata.st_mode))
                output.write(b"".join(lines)); output.flush(); os.fsync(output.fileno())
            os.replace(temporary, path)
            directory = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(directory)
            finally: os.close(directory)
        finally:
            if os.path.exists(temporary): os.unlink(temporary)
        print(json.dumps({"record": desired}))
except (ValueError, TypeError, KeyError, OSError):
    fail(4)
' "$@"
