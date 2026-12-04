"""Artifact verification must fail closed before any service is launched."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('release_smoke',ROOT/'tests/release/smoke.py')
smoke=importlib.util.module_from_spec(spec);spec.loader.exec_module(smoke)

class ArtifactTests(unittest.TestCase):
    def package(self,root):
        (root/'release.json').write_text(json.dumps(dict(component='sdk',compatibility=smoke.compatibility(),bundled_drivers=[])))
        data=(root/'release.json').read_bytes()
        (root/'SHA256SUMS').write_text(hashlib.sha256(data).hexdigest()+'  release.json\n')

    def test_modified_extra_missing_and_traversal_files_are_rejected(self):
        for mutation in ['modified','extra','missing','traversal','duplicate']:
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);self.package(root)
                if mutation=='modified':(root/'release.json').write_text('{}')
                if mutation=='extra':(root/'extra.exe').write_bytes(b'unlisted')
                if mutation=='missing':(root/'SHA256SUMS').write_text('0'*64+'  missing\n')
                if mutation=='traversal':(root/'SHA256SUMS').write_text('0'*64+'  ../outside\n')
                if mutation=='duplicate':
                    p=root/'SHA256SUMS';p.write_text(p.read_text()*2)
                with self.assertRaises((ValueError,KeyError,FileNotFoundError)):
                    smoke.verify(root,'sdk')

    def test_matching_manifest_and_checksums_are_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);self.package(root)
            self.assertEqual(smoke.verify(root,'sdk')['component'],'sdk')
            with self.assertRaises(ValueError):smoke.verify(root,'service')

if __name__=='__main__':unittest.main()
