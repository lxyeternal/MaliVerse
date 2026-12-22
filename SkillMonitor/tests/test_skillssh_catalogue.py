"""skills.sh catalogue: owner and repository pages. No database and no network needed.

    docker run --rm -v "$PWD/SkillMonitor":/src:ro -w /src -e PYTHONPATH=/src \
        maliverse_skillmonitor:latest python -m unittest tests.test_skillssh_catalogue
"""
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

import requests

from crawler import skillssh_collector as mod


def owner_page(owner, repos):
    return "".join(f'<a class="x" href="/{owner}/{r}"><h3>{r}</h3><p>{n:,}<!-- --> <!-- -->skills<!-- -->:'
                   f'<!-- --> a, b<!-- --> +9 more</p><span>5.1K</span></a>' for r, n in repos.items())


def repo_page(repo, skills):
    return f'<a href="/{repo}">x</a>' + "".join(f'<a href="/{repo}/{s}">{s}</a>' for s in skills)


class State:
    """The few calls the collector makes on the state collection."""
    def __init__(self):
        self.docs = {}

    def find_one(self, q, proj=None):
        return self.docs.get(q["_id"])

    def find(self, q, proj=None):
        return [d for k, d in self.docs.items() if k.startswith("skillssh-owner:")]

    def update_one(self, q, upd, upsert=False):
        self.docs.setdefault(q["_id"], {"_id": q["_id"]}).update(upd["$set"])


class Db:
    def __init__(self):
        self.source_state = State()


class CatalogueTest(unittest.TestCase):
    def setUp(self):
        self.c, self.db = mod.SkillsShCollector(), Db()
        self.pages, self.read, self.fetched = {}, [], []
        self.disk = True

        def page(path):
            self.read.append(path)
            if path not in self.pages:
                raise requests.HTTPError("404")
            return self.pages[path]

        def process_repo(db, repo, skills):
            self.fetched.append((repo, skills))
            return {"listed": len(skills), "new": len(skills), "missing": 0, "known": 0}

        self.c._page = page
        self.real_process_repo, self.c.process_repo = self.c.process_repo, process_repo
        p = patch.object(mod.archive, "disk_ok", lambda: self.disk)
        p.start()
        self.addCleanup(p.stop)

    def run_owner(self, sitemap, stop=lambda: False):
        return self.c.process_owner(self.db, "acme", sitemap, stop)

    def test_every_repository_and_skill_is_taken(self):
        self.pages = {"acme": owner_page("acme", {"one": 2, "two": 1}),
                      "acme/one": repo_page("acme/one", ["a", "b"]), "acme/two": repo_page("acme/two", ["c"])}
        totals = self.run_owner({"acme/one": ["a", "gone-from-page"]})
        self.assertEqual(self.fetched, [("acme/one", ["a", "b", "gone-from-page"]), ("acme/two", ["c"])])
        self.assertEqual(self.db.source_state.docs["skillssh:acme/one"]["listed_count"], 2)
        self.assertEqual((totals["repos"], totals["owners_done"]), (2, 1))

    def test_repository_page_is_read_again_only_when_the_count_changes(self):
        self.pages = {"acme": owner_page("acme", {"one": 1}), "acme/one": repo_page("acme/one", ["a"])}
        self.run_owner({})
        self.run_owner({})
        self.assertEqual(self.read.count("acme/one"), 1)
        self.pages = {"acme": owner_page("acme", {"one": 2}), "acme/one": repo_page("acme/one", ["a", "b"])}
        self.run_owner({})
        self.assertEqual(self.fetched[-1], ("acme/one", ["a", "b"]))

    def test_same_count_is_read_again_after_a_week_or_when_the_page_was_short(self):
        self.pages = {"acme": owner_page("acme", {"one": 1}), "acme/one": repo_page("acme/one", ["a"])}
        self.run_owner({})
        self.db.source_state.docs["skillssh:acme/one"]["listed_at"] = (
            datetime.utcnow() - timedelta(days=8)).isoformat()
        self.pages["acme/one"] = repo_page("acme/one", ["swapped"])
        self.run_owner({})
        self.assertEqual(self.fetched[-1], ("acme/one", ["swapped"]))
        self.pages["acme"] = owner_page("acme", {"one": 3})
        self.run_owner({})
        self.run_owner({})
        self.assertEqual(self.read.count("acme/one"), 4)

    def test_count_comes_from_the_paragraph_and_bad_names_are_dropped(self):
        page = owner_page("acme", {"5skills": 1200, "..": 1, "%2e%2e": 1, "a%2Fb": 1})
        self.assertEqual(self.c.parse_owner_page(page, "acme"), {"acme/5skills": 1200})

    def test_owner_redirected_to_its_only_repository(self):
        self.pages = {"acme": repo_page("acme/only", ["a", "b"]), "acme/only": repo_page("acme/only", ["a", "b"])}
        self.run_owner({})
        self.assertEqual(self.fetched, [("acme/only", ["a", "b"])])

    def test_unchanged_repository_clears_an_old_tarball_error(self):
        class R:
            status_code = 304
            def close(self): pass
        self.c.session.get = lambda *a, **k: R()
        self.db.source_state.docs["skillssh:acme/big"] = {
            "error": "tarball larger than 1 bytes", "etag": "x", "skills": ["a"],
            "checked_at": (datetime.utcnow() - timedelta(days=8)).isoformat()}
        self.real_process_repo(self.db, "acme/big", ["a"])
        self.assertIsNone(self.db.source_state.docs["skillssh:acme/big"]["error"])

    def test_unreadable_owner_page_falls_back_to_the_sitemap_and_is_not_stamped(self):
        totals = self.run_owner({"acme/one": ["a"]})
        self.assertEqual(self.fetched, [("acme/one", ["a"])])
        self.assertNotIn("skillssh-owner:acme", self.db.source_state.docs)
        self.assertEqual(totals["owners_done"], 0)

    def test_owner_cut_short_by_the_disk_floor_is_not_stamped(self):
        self.pages = {"acme": owner_page("acme", {"one": 1})}
        self.disk = False
        self.run_owner({})
        self.assertEqual((self.read, self.fetched), ([], []))
        self.assertNotIn("skillssh-owner:acme", self.db.source_state.docs)

    def test_repository_name_differing_in_case_is_fetched_once(self):
        self.pages = {"acme": owner_page("acme", {"One": 1}), "acme/one": repo_page("acme/One", ["a"])}
        self.run_owner({"acme/one": ["a"]})
        self.assertEqual(len(self.fetched), 1)

    def test_slow_repository_is_left_alone_for_a_week(self):
        self.c.session.get = lambda *a, **k: self.fail("must not download")
        self.db.source_state.docs["skillssh:acme/big"] = {
            "error": "tarball not finished after 900s (1 bytes)", "checked_at": datetime.utcnow().isoformat()}
        self.assertEqual(self.real_process_repo(self.db, "acme/big", ["a"])["skipped_slow_repo"], 1)
        self.db.source_state.docs["skillssh:acme/big"]["checked_at"] = (
            datetime.utcnow() - timedelta(days=8)).isoformat()
        with self.assertRaises(AssertionError):
            self.real_process_repo(self.db, "acme/big", ["a"])

    def test_sweep_takes_never_checked_owners_first(self):
        self.db.source_state.docs = {"skillssh-owner:old": {"_id": "skillssh-owner:old", "checked_at": "2026-01-01"}}
        seen = []
        self.c.fetch_catalogue = lambda: {"old": {}, "new": {}}
        self.c.process_owner = lambda db, owner, sm, stop: seen.append(owner) or {"owners_done": 1}
        import tempfile, pathlib
        self.c.staging_dir = pathlib.Path(tempfile.mkdtemp()) / "s"
        with patch.object(mod, "get_db_manager", lambda: self.db), \
                patch.object(mod.SkillMonitorConfig, "DOWNLOAD_WORKERS", 1):
            totals = self.c.sweep()
        self.assertEqual((seen, totals["owners_done"]), (["new", "old"], 2))

    def test_sitemaps_give_owners_and_skip_web_sites(self):
        docs = {"index": "<loc>https://www.skills.sh/sitemap-owners.xml</loc><loc>https://www.skills.sh/sitemap-skills-1.xml</loc>",
                "https://www.skills.sh/sitemap-owners.xml": "<loc>https://www.skills.sh/Acme</loc><loc>https://www.skills.sh/acme/r</loc><loc>https://www.skills.sh/docs.example.com</loc>",
                "https://www.skills.sh/sitemap-skills-1.xml": "<loc>https://www.skills.sh/acme/r/s1</loc>"}

        class R:
            def __init__(self, t): self.text = t
            def raise_for_status(self): pass
        self.c.session.get = lambda u, timeout=None: R(docs.get(u, docs["index"]))
        self.assertEqual(self.c.fetch_catalogue(), {"Acme": {"acme/r": ["s1"]}})


if __name__ == "__main__":
    unittest.main()
