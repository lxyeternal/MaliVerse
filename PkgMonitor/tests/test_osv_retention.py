"""The daily archive cleanup, against a throwaway MongoDB and a local stand-in for the OSV repository.

    docker network create pmtest
    docker run -d --rm --name pmtest-mongo --network pmtest -m 1g mongo:7.0 --wiredTigerCacheSizeGB 0.25
    docker run --rm --network pmtest -v "$PWD/PkgMonitor":/src:ro -w /src -e PYTHONPATH=/src \
        -e MONGODB_URL=mongodb://pmtest-mongo:27017 -e MONGO_DATABASE=pkgmonitor_test \
        maliverse_pkgmonitor:latest python -m unittest tests.test_osv_retention
    docker rm -f pmtest-mongo; docker network rm pmtest
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

if not os.environ.get("MONGO_DATABASE", "").endswith("_test"):
    raise RuntimeError("these tests delete files and write to MongoDB: MONGO_DATABASE must end in _test")

import osv_retention as mod


class RetentionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.origin = os.path.join(self.tmp, "origin")
        self.git("init", "-q", "-b", "main", self.origin, cwd=self.tmp)
        self.advise("malicious", "npm", "@evil/listed", ["1.0.0"])
        self.advise("withdrawn", "npm", "withdrawn", [])
        self.advise("malicious", "pypi", "Bad_Name", ["2.0"])
        for name, value in (("OSV_URL", self.origin), ("OSV_DIR", os.path.join(self.tmp, "clone"))):
            p = patch.object(mod, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.client, self.db = mod._mongo()
        self.addCleanup(self.client.close)
        self.db.pyguard_threats.drop()
        self.db.pyguard_threats.create_index([("package_manager", 1), ("detection_time", -1)])

    def git(self, *args, cwd=None):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd or self.origin,
                       check=True, capture_output=True)

    def advise(self, state, eco, name, versions, ranges=()):
        path = os.path.join(self.origin, "osv", state, eco, name.replace("/", "_"))
        os.makedirs(path)
        with open(os.path.join(path, "MAL-1.json"), "w") as f:
            json.dump({"affected": [{"package": {"ecosystem": "PyPI" if eco == "pypi" else eco, "name": name},
                                     "versions": versions, "ranges": list(ranges)}]}, f)
        self.git("add", "-A")
        self.git("commit", "-qm", name)

    def package(self, name, version="1.0.0", manager="npm", days=3, guarddog=0, pyguard=0):
        folder = os.path.join(self.tmp, "pkgs", manager, name, version)
        os.makedirs(folder)
        path = os.path.join(folder, "a.tgz")
        open(path, "w").close()
        when = (datetime.utcnow() - timedelta(days=days)).isoformat()
        self.db.pyguard_threats.insert_one({
            "package_manager": manager, "package_name": name, "version": version, "created_at": when,
            "detection_time": when, "local_path": path,
            "detection_results": {"guarddog": guarddog, "pyguard": pyguard}})
        return path

    def test_only_old_unflagged_unlisted_archives_are_removed(self):
        gone = [self.package("plain"), self.package("@evil/listed", "9.9.9"), self.package("plain", "2.0", "pypi"),
                self.package("dogtimeout", guarddog=2), self.package("dogerror", guarddog=3)]
        kept = [self.package("fresh", days=1), self.package("dog", guarddog=1), self.package("ours", pyguard=1),
                self.package("oursdogerror", guarddog=3, pyguard=1), self.package("@evil/listed", guarddog=3),
                self.package("withdrawn", "7"), self.package("bad-name", "2.0", "pypi")]
        stats = mod.run_cleanup(dry_run=False)
        self.assertEqual([os.path.exists(p) for p in gone], [False] * 5)
        self.assertEqual([os.path.exists(p) for p in kept], [True] * 7)
        self.assertEqual((stats["removed"], stats["kept_osv"], stats["kept_pyguard"], stats["listed_after_removal"]),
                         (5, 3, 2, 0))
        self.assertEqual(self.db.pyguard_threats.count_documents({}), 12)
        self.assertEqual(self.db.pyguard_threats.count_documents({"retention_state": "removed"}), 5)

    def test_archives_neither_tool_could_scan_are_kept(self):
        kept = [self.package(f"unscanned{g}{p}", guarddog=g, pyguard=p) for g in (2, 3) for p in (2, 3, None)]
        gone = self.package("pyguardfailed", guarddog=0, pyguard=3)
        stats = mod.run_cleanup(dry_run=False)
        self.assertEqual([os.path.exists(p) for p in kept], [True] * 6)
        self.assertFalse(os.path.exists(gone))
        self.assertEqual((stats["kept_unscanned"], stats["removed"]), (6, 1))

    def test_an_advisory_published_since_the_last_run_counts(self):
        mod.run_cleanup(dry_run=False)
        path = self.package("newly-listed")
        self.advise("malicious", "npm", "newly-listed", [])
        mod.run_cleanup(dry_run=False)
        self.assertTrue(os.path.exists(path))

    def test_nothing_is_removed_when_osv_cannot_be_fetched(self):
        mod.run_cleanup(dry_run=False)                 # an older copy is on disk
        path = self.package("plain")
        with patch.object(mod, "OSV_URL", os.path.join(self.tmp, "missing")), self.assertRaises(RuntimeError):
            mod.run_cleanup(dry_run=False)
        self.assertTrue(os.path.exists(path))

    def test_a_range_protects_versions_that_are_not_listed(self):
        self.advise("malicious", "npm", "ranged", ["999.9.9"],
                    [{"type": "SEMVER", "events": [{"introduced": "0"}]}])
        path = self.package("ranged", "1.2.3")
        mod.run_cleanup(dry_run=False)
        self.assertTrue(os.path.exists(path))

    def test_dry_run_removes_nothing(self):
        path = self.package("plain")
        self.assertEqual(mod.run_cleanup()["would_remove"], 1)
        self.assertTrue(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()
