#!/usr/bin/python3
"""Record completion without claiming successful revocation on CLI failure."""
import os
import subprocess
import tempfile
import time
from pathlib import Path

root = Path('/var/lib/xenkeep')
root.mkdir(mode=0o700, parents=True, exist_ok=True)
try:
    result = subprocess.run(['/usr/local/bin/xenkeep', '-c', '/etc/xenkeep/access.yaml', 'reconcile-access'],
                            stdin=subprocess.DEVNULL, timeout=50, check=False)
except subprocess.TimeoutExpired:
    result = subprocess.CompletedProcess([], 124)
except OSError:
    result = subprocess.CompletedProcess([], 127)
metrics = f'xenkeep_access_reconcile_success {int(result.returncode == 0)}\n'
previous = root / 'access-reconcile.last-success'
if result.returncode == 0:
    stamp = str(int(time.time()))
    fd, path = tempfile.mkstemp(dir=root)
    try:
        with os.fdopen(fd, 'w') as output:
            output.write(stamp)
            output.flush()
            os.fsync(output.fileno())
        os.replace(path, previous)
    finally:
        if os.path.exists(path): os.unlink(path)
metrics += 'xenkeep_access_reconcile_last_success_seconds ' + (previous.read_text() if previous.exists() else '0') + '\n'
fd, path = tempfile.mkstemp(dir=root)
try:
    with os.fdopen(fd, 'w') as output:
        output.write(metrics)
        output.flush()
        os.fsync(output.fileno())
    os.replace(path, root / 'access-reconcile.prom')
finally:
    if os.path.exists(path): os.unlink(path)
raise SystemExit(result.returncode)
