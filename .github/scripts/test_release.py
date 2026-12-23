import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

import release


class ReleasePolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def test_exact_tag_match_including_prerelease(self):
        manifest = self.directory / "Cargo.toml"
        manifest.write_text('[package]\nname = "portlink"\nversion = "1.2.3-beta.1"\n')
        self.assertEqual(release.validate_tag(manifest, "v1.2.3-beta.1"), "1.2.3-beta.1")
        for tag in ("1.2.3-beta.1", "v1.2.3", "V1.2.3-beta.1", "v1.2.3-beta.1 "):
            with self.assertRaises(ValueError):
                release.validate_tag(manifest, tag)

    @patch.object(release, "urlopen")
    def test_only_404_is_absent(self, request):
        for code in (401, 403, 429, 500, 503):
            request.side_effect = HTTPError("https://example.invalid", code, "", {}, None)
            with self.assertRaises(HTTPError):
                release.crate_published("1.2.3")
        request.side_effect = URLError("connection failed")
        with self.assertRaises(URLError):
            release.crate_published("1.2.3")
        request.side_effect = HTTPError("https://example.invalid", 404, "", {}, None)
        self.assertFalse(release.crate_published("1.2.3"))

    @patch.object(release, "urlopen")
    def test_registry_success_must_contain_requested_version(self, request):
        response = Mock(status=200)
        request.return_value.__enter__.return_value = response
        response.read.return_value = json.dumps({"version": {"num": "1.2.3"}})
        self.assertTrue(release.crate_published("1.2.3"))
        response.read.return_value = json.dumps({"version": {"num": "9.9.9"}})
        with self.assertRaises(RuntimeError):
            release.crate_published("1.2.3")

    def input_archives(self):
        for name in release.ASSETS:
            (self.directory / name).write_bytes(name.encode())
        return [self.directory / name for name in sorted(release.ASSETS)]

    def asset(self, path, value=None):
        value = release.digest(path) if value is None else value
        return {"name": path.name, "digest": "sha256:" + value}

    @patch.object(release, "gh")
    @patch.object(release, "release_api")
    def test_upload_only_missing_artifacts(self, api, gh):
        archives = self.input_archives()
        api.return_value = {"assets": [self.asset(archives[0]), self.asset(archives[2])]}
        release.publish_release("owner/repo", "v1.2.3", self.directory)
        gh.assert_called_once_with(
            "upload", "v1.2.3", str(archives[1]), str(archives[3]),
            str(self.directory / "SHA256SUMS.txt"),
        )

    @patch.object(release, "gh")
    @patch.object(release, "release_api")
    def test_mismatch_refuses_all_uploads(self, api, gh):
        archives = self.input_archives()
        api.return_value = {"assets": [self.asset(archives[-1], "0" * 64)]}
        with self.assertRaisesRegex(RuntimeError, "refusing to overwrite"):
            release.publish_release("owner/repo", "v1.2.3", self.directory)
        gh.assert_not_called()

    @patch.object(release, "gh")
    @patch.object(release, "release_api")
    def test_checksum_conflict_refuses_upload(self, api, gh):
        self.input_archives()
        checksum = self.directory / "SHA256SUMS.txt"
        api.return_value = {"assets": [self.asset(checksum, "0" * 64)]}
        with self.assertRaisesRegex(RuntimeError, "refusing to overwrite"):
            release.publish_release("owner/repo", "v1.2.3", self.directory)
        gh.assert_not_called()

    @patch.object(release, "gh")
    @patch.object(release, "release_api")
    def test_complete_match_is_noop(self, api, gh):
        self.input_archives()
        files = release.prepare_assets(self.directory)
        api.return_value = {"assets": [self.asset(path) for path in files]}
        (self.directory / "SHA256SUMS.txt").unlink()
        release.publish_release("owner/repo", "v1.2.3", self.directory)
        gh.assert_not_called()

    @patch.object(release, "gh")
    @patch.object(release, "release_api")
    def test_create_requires_existing_tag(self, api, gh):
        self.input_archives()
        api.return_value = None
        release.publish_release("owner/repo", "v1.2.3", self.directory)
        self.assertEqual(gh.call_args.args[:6],
                         ("create", "v1.2.3", "--verify-tag", "--title",
                          "PortLink v1.2.3", "--generate-notes"))

    @patch.object(release, "gh")
    def test_old_asset_without_digest_is_downloaded_and_hashed(self, gh):
        path = self.directory / "old.zip"
        path.write_bytes(b"existing bytes")
        def download(*args):
            (Path(args[-1]) / "old.zip").write_bytes(path.read_bytes())
        gh.side_effect = download
        self.assertEqual(release.remote_digest("v1.2.3", {"name": "old.zip"}), release.digest(path))

    def test_incomplete_artifact_set_is_rejected(self):
        self.input_archives()[0].unlink()
        with self.assertRaisesRegex(RuntimeError, "unexpected artifact set"):
            release.prepare_assets(self.directory)


if __name__ == "__main__":
    unittest.main()
