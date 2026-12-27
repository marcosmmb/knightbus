"""Exercise release preparation and publish gates without a network or credentials."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import publish_release as publisher
import release
import release_assets as assets
import release_pr as pr

COMMIT = "a" * 40
REPO = "example/project"
TAG = "v1.0.0-rc.1"
SIGNING = dict(macos="adhoc", windows="unsigned", linux="unsigned")


class Versions(unittest.TestCase):
    def test_version_order_and_syntax(self):
        versions = ["0.1.0", "0.2.0-rc.2", "0.2.0-rc.10", "0.2.0", "1.0.0"]
        self.assertEqual(sorted(reversed(versions), key=pr.order), versions)
        for invalid in ("", "v1.2.3", "01.2.3", "1.2", "1.2.3-rc.0", "1.2.3-rc.01",
                        "1.2.3+metadata", "1.2.3\n", "1.2.3;echo"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                pr.order(invalid)

    def test_changes_are_limited_to_product_versions(self):
        old = release.VERSION
        new = f"{pr.order(old)[0] + 1}.0.0-rc.1"
        original = {path: (pr.ROOT / path).read_text(encoding="utf-8")
                    for path in (*pr.MANIFESTS, *pr.LOCKFILES)}
        with patch.object(pr, "read", side_effect=lambda _, path: original[path]):
            files = pr.changes("base", new)
            with self.assertRaises(ValueError):
                pr.changes("base", old)
        for path, content in files.items():
            self.assertIn(new, content)
            if path in pr.LOCKFILES:
                before = tomllib.loads(original[path])["package"]
                after = tomllib.loads(content)["package"]
                for previous, current in zip(before, after, strict=True):
                    if "source" in previous or previous["name"] == "knightbus-fuzz":
                        self.assertEqual(current, previous)
                    else:
                        self.assertEqual(current, dict(previous, version=new))

    def test_merge_rejects_extra_files_changed_contents_and_conflicting_tags(self):
        with patch.object(pr, "changes", return_value={"Cargo.toml": "expected"}), \
                patch.object(pr, "git") as git, patch.object(pr, "read") as read:
            branch = "release/" + TAG
            git.side_effect = ["Cargo.toml\ncode.rs"]
            with self.assertRaisesRegex(ValueError, "only"):
                pr.verify(branch)
            git.side_effect = ["Cargo.toml", ""]
            read.return_value = "unexpected"
            with self.assertRaisesRegex(ValueError, "Unexpected"):
                pr.verify(branch)
            read.return_value = "expected"
            git.side_effect = ["Cargo.toml", "", TAG, COMMIT, "other"]
            with self.assertRaisesRegex(ValueError, "another commit"):
                pr.verify(branch)
            git.side_effect = ["Cargo.toml", "", ""]
            self.assertEqual(pr.verify(branch), TAG)

    def test_generate_pr_uses_fetched_main_and_never_replaces_a_branch(self):
        remote = f"https://github.com/{REPO}.git"
        branch = "release/" + TAG
        with tempfile.TemporaryDirectory() as root, patch.object(pr, "ROOT", Path(root)), \
                patch.object(pr, "git") as git, patch.object(pr, "verify") as verify, \
                patch.object(pr, "changes", return_value={"Cargo.toml": "version"}) as changes, \
                patch.object(subprocess, "check_output", side_effect=["WRITE", "changes"]), \
                patch.object(subprocess, "run") as run:
            git.side_effect = ["", remote, remote, "", COMMIT, "workflow", "", "", "", "", ""]
            pr.prepare(TAG[1:], False)
            changes.assert_called_once_with(COMMIT, TAG[1:])
            git.assert_any_call("switch", "--no-track", "-c", branch, COMMIT)
            verify.assert_called_once_with(branch)
            git.assert_called_with("push", "-u", f"--force-with-lease=refs/heads/{branch}:",
                                   "origin", f"HEAD:refs/heads/{branch}")
            self.assertEqual((Path(root) / "Cargo.toml").read_text(), "version")
            self.assertEqual(run.call_args.args[0], [
                "gh", "pr", "create", "--repo", REPO, "--base", "main", "--head", branch,
                "--title", "Release KnightBus " + TAG, "--body-file", "-",
            ])
            self.assertIn("prerelease", run.call_args.kwargs["input"])

    def test_preview_never_writes_and_creation_rejects_dirty_worktrees(self):
        with patch.object(pr, "git", return_value=" M Cargo.toml") as git, \
                patch.object(pr, "changes", return_value={}) as changes, patch("builtins.print"):
            pr.prepare("1.0.0", True)
            git.assert_not_called()
            changes.assert_called_once_with("HEAD", "1.0.0")
            with self.assertRaisesRegex(ValueError, "stash"):
                pr.prepare("1.0.0", False)
            git.assert_called_once_with("status", "--porcelain")

    def test_rc_stamps_with_and_without_build_suffix(self):
        for stamp in (TAG, TAG + "-abcdef1"):
            result = subprocess.CompletedProcess([], 0, "KnightBus Desktop " + stamp)
            with patch.object(subprocess, "run", return_value=result):
                self.assertEqual(release.package.product_version(Path("desktop")), stamp)

    def test_signing_policy_is_explicit_and_rejects_typos(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(assets.signing_policy(), SIGNING)
            os.environ.update(MACOS_SIGNING="enabled", WINDOWS_SIGNING="enabled")
            self.assertEqual(assets.signing_policy()["macos"], "developer-id-notarized")
            self.assertEqual(assets.signing_policy()["windows"], "authenticode")
            os.environ["MACOS_SIGNING"] = "yes"
            with self.assertRaises(ValueError):
                assets.signing_policy()

    def test_notary_failure_never_staples(self):
        with patch.object(release, "output", return_value='{"status":"Invalid"}'), \
                patch.object(release, "run") as command, self.assertRaises(ValueError):
            release.notarize(Path("disk.dmg"), "profile", Path("disk.dmg"))
        command.assert_not_called()


class Downloads(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for target, (system, _) in assets.PLATFORMS.items():
            folder = self.root / f"knightbus-{target}"
            folder.mkdir()
            records = []
            for component in assets.COMPONENTS:
                path = folder / assets.filename(target, component)
                metadata = dict(component=component, target=target, version=TAG, source_commit=COMMIT,
                                signing=SIGNING[system], compatibility=release.compatibility(),
                                official=True, source_dirty=False, bundled_drivers=[], runtime_baseline="fixture")
                if path.suffix == ".zip":
                    with zipfile.ZipFile(path, "w") as archive:
                        archive.writestr(assets.INDEX, json.dumps(metadata))
                else:
                    path.write_bytes(b"installer")
                records.append(dict(package=metadata, name=path.name, sha256=assets.digest(path)))
            release.json_write(folder / "packages.json", records)

    def assemble(self):
        return assets.assemble(self.root, self.root / "dist", REPO, TAG, COMMIT, SIGNING)

    def test_complete_release(self):
        entries = self.assemble()
        self.assertEqual(len(entries), 12)
        directory = self.root / "dist"
        self.assertEqual(len(list(directory.iterdir())), 14)
        self.assertTrue((directory / "knightbus-desktop-linux-x64.deb").is_file())
        self.assertTrue((directory / "knightbus-desktop-windows-x64.exe").is_file())
        self.assertTrue((directory / "knightbus-desktop-macos-arm64.dmg").is_file())
        self.assertEqual(json.loads((directory / assets.INDEX).read_text())["assets"], entries)
        for entry in entries:
            self.assertEqual(entry["url"], f"https://github.com/{REPO}/releases/download/{TAG}/{entry['name']}")
        for line in (directory / assets.CHECKSUMS).read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(assets.digest(directory / name), digest)

    def test_no_mixed_or_unofficial_payloads(self):
        manifest = next(self.root.glob("*/packages.json"))
        original = manifest.read_text()
        for field, value in dict(source_dirty=True, official=False, source_commit="other",
                                 signing="unknown", compatibility={}, version="wrong").items():
            records = json.loads(original)
            records[0]["package"][field] = value
            release.json_write(manifest, records)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "metadata"):
                assets.assemble(self.root, self.root / field, REPO, TAG, COMMIT, SIGNING)

    def test_modified_download(self):
        next(self.root.glob("*/*.dmg")).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "digest"):
            self.assemble()

    def test_missing_download(self):
        next(self.root.glob("*/*.zip")).unlink()
        with self.assertRaisesRegex(ValueError, "asset list"):
            self.assemble()


@patch.dict(os.environ, {"GITHUB_REPOSITORY": REPO})
class Publication(unittest.TestCase):
    def test_refuse_published_version_or_unrelated_draft(self):
        for draft in (False, True):
            existing = dict(tag_name=TAG, prerelease=True, draft=draft, body="manual draft")
            with patch.object(publisher, "releases", return_value=[existing]), \
                    patch.object(publisher, "api") as api, self.assertRaises(ValueError):
                publisher.publish(Path("."), TAG, COMMIT, SIGNING)
            api.assert_not_called()

    def test_never_move_tag(self):
        refs = [{"ref": f"refs/tags/{TAG}", "object": {"sha": "other"}}]
        with patch.object(publisher, "api", return_value=refs) as api, self.assertRaises(ValueError):
            publisher.check_tag(TAG, COMMIT, create=True)
        self.assertEqual(api.call_count, 1)

    def test_stable_release_order(self):
        existing = [dict(tag_name="v1.0.1", draft=False, prerelease=False)]
        self.assertTrue(publisher.latest("v1.0.2", existing))
        self.assertFalse(publisher.latest("v1.0.0", existing))
        self.assertFalse(publisher.latest("v2.0.0-rc.1", existing))

    def test_draft_can_resume_only_after_digest_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(publisher, "releases") as releases, \
                patch.object(publisher, "api") as api, patch.object(subprocess, "run") as upload:
            path = Path(tmp) / "asset.zip"
            path.write_bytes(b"content")
            draft = dict(id=1, draft=True, tag_name=TAG, prerelease=True,
                         body=publisher.notes(TAG, COMMIT, SIGNING))
            refs = [{"ref": f"refs/tags/{TAG}", "object": {"sha": COMMIT}}]
            uploaded = dict(id=2, name=path.name, digest="sha256:" + assets.digest(path), state="uploaded")
            releases.return_value = []
            api.side_effect = [[], {}, draft, [], [dict(uploaded, digest="wrong")]]
            with self.assertRaisesRegex(ValueError, "digests"):
                publisher.publish(path.parent, TAG, COMMIT, SIGNING)
            upload.assert_called_once()
            self.assertFalse(any("PATCH" in call.args for call in api.call_args_list))
            releases.return_value = [draft]
            api.side_effect = [refs, [uploaded], [uploaded], refs, {"html_url": "fixture"}]
            publisher.publish(path.parent, TAG, COMMIT, SIGNING)
            upload.assert_called_once()
            api.assert_called_with("releases/1", "PATCH", draft=False, prerelease=True, make_latest="false")
