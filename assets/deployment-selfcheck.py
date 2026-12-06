#!/usr/bin/python3
"""Non-root, network-free checks; parent may run with Python's unittest runner."""
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import deployment

class InstallerSafety(unittest.TestCase):
    def test_archive_cannot_escape_staging(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / 'artifact.zip'
            with zipfile.ZipFile(archive, 'w') as output:
                output.writestr('../escaped', 'untrusted')
            with self.assertRaises(deployment.Incident):
                deployment.unpack(archive, root / 'stage')
            self.assertFalse((root / 'escaped').exists())

    def test_mismatched_download_is_not_installable(self):
        class Opener:
            def open(self, *args, **kwargs):
                return io.BytesIO(b'tampered executable')
        with tempfile.TemporaryDirectory() as temporary, patch.object(deployment.urllib.request, 'build_opener', return_value=Opener()):
            with self.assertRaises(deployment.Incident):
                deployment.fetch({'artifact': 'https://github.com/example/release', 'sha256': '0' * 64}, Path(temporary) / 'artifact')
            self.assertFalse((Path(temporary) / 'installed').exists())

    def test_redirect_cannot_downgrade_tls_or_leave_publishers(self):
        for url in ('http://github.com/file', 'https://attacker.example/file', 'https://user:password@github.com/file'):
            with self.subTest(url=url), self.assertRaises(deployment.Incident):
                deployment.Redirect().redirect_request(None, None, 302, '', {}, url)

    def test_ip_literals_are_canonical_and_bracket_ipv6(self):
        self.assertEqual(deployment.ip_literal('192.0.2.1'), '192.0.2.1')
        self.assertEqual(deployment.ip_literal('2001:db8::1'), '[2001:db8::1]')

if __name__ == '__main__':
    unittest.main()
