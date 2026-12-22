"""Extraction of hostile archives.

    docker run --rm -v "$PWD/PkgMonitor":/src:ro -w /src -e PYTHONPATH=/src \
        maliverse_pkgmonitor:latest python -m unittest tests.test_depress_file
"""
import io
import os
import tarfile
import tempfile
import unittest

from crawler.utils.depress_file import depresspkg


class ExtractTest(unittest.TestCase):
    def test_members_outside_the_target_are_skipped_and_the_rest_is_extracted(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = os.path.join(tmp, "p.tgz")
            with tarfile.open(archive, "w:gz") as tar:
                for name in ("package/index.js", "../../../escaped", "package/z.js"):
                    info = tarfile.TarInfo(name)
                    info.size = 1
                    tar.addfile(info, io.BytesIO(b"x"))
                link = tarfile.TarInfo("package/link")
                link.type, link.linkname = tarfile.SYMTYPE, "../../../../etc"
                tar.addfile(link)
            out = depresspkg(archive, "p", "1.0", os.path.join(tmp, "a", "b", "unzip"))
            self.assertEqual(sorted(os.listdir(os.path.join(out, "package"))), ["index.js", "z.js"])
            found = [f for _, _, files in os.walk(tmp) for f in files]
            self.assertNotIn("escaped", found)


if __name__ == "__main__":
    unittest.main()
