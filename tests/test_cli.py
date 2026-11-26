import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from kitscan import __version__
from kitscan.cli import main
from kitscan.keys import fingerprint
from tests.helpers import eml, fake_key, kit_pdf

REPO = Path(__file__).resolve().parents[1]


class Cli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        for d in ("Downloads", "Dropbox", "Documents"):
            (self.home / d).mkdir()
        self.key = fake_key(50, account="TS3MH5")
        self.secret = self.key.split("-", 2)[2]          # the 26 characters that must never be printed

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": str(self.home), "XDG_DATA_HOME": str(self.home / "xdg")}), \
                mock.patch("kitscan.cli.platform.system", return_value="Linux"), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def assert_no_secret(self, *texts):
        for t in texts:
            for form in (self.secret, self.secret.replace("-", ""), self.key, self.key.replace("-", "")):
                self.assertNotIn(form, t)

    def test_clean_machine_exits_0(self):
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("No Emergency Kit or Secret Key found", out)

    def test_report_masks_keys_and_marks_the_cloud_copy(self):
        (self.home / "Downloads/1Password Emergency Kit.pdf").write_bytes(kit_pdf(self.key))
        (self.home / "Dropbox/old.eml").write_bytes(eml(kit_pdf(self.key)))
        code, out, err = self.run_main()
        self.assertEqual(code, 1)
        self.assert_no_secret(out, err)
        self.assertIn("A3-TS3MH5-******-*****-*****-*****-*****", out)
        self.assertIn("same key as [", out)
        self.assertIn("Dropbox (synced to the cloud)", out)
        self.assertIn("Regenerate Secret Key", out)
        self.assertIn("2 hold 1 distinct Secret Key(s), 1 of them in cloud-synced folders", out)

    def test_hide_id(self):
        (self.home / "Downloads/1Password Emergency Kit.pdf").write_bytes(kit_pdf(self.key))
        code, out, _ = self.run_main("--hide-id")
        self.assertNotIn("TS3MH5", out)
        self.assertIn("A3-******-******", out)

    def test_json(self):
        (self.home / "Downloads/1Password Emergency Kit.pdf").write_bytes(kit_pdf(self.key, freetext="pw"))
        code, out, err = self.run_main("--json")
        self.assert_no_secret(out, err)
        data = json.loads(out)
        f = data["findings"][0]
        self.assertTrue(f["named_like_kit"])
        self.assertEqual(f["keys"], [{"masked": "A3-TS3MH5-******-*****-*****-*****-*****",
                                      "account_id": "TS3MH5", "fingerprint": fingerprint(self.key)}])
        self.assertEqual(f["typed_notes"], 1)
        self.assertEqual(data["version"], __version__)
        code, out, _ = self.run_main("--json", "--hide-id")
        self.assertIsNone(json.loads(out)["findings"][0]["keys"][0]["account_id"])

    def test_given_paths_and_list_roots(self):
        p = self.home / "elsewhere.txt"
        p.write_text(f"key {self.key}")
        code, out, _ = self.run_main(str(p))
        self.assertEqual(code, 1)
        self.assertIn("given path", out)
        code, out, _ = self.run_main("--list-roots")
        self.assertEqual(code, 0)
        self.assertIn("Dropbox", out)
        self.assertIn("synced", out)

    def test_bad_arguments(self):
        with self.assertRaises(SystemExit) as cm:
            self.run_main("--max-mb", "0")
        self.assertEqual(cm.exception.code, 2)

    def test_module_entry_point(self):
        r = subprocess.run([sys.executable, "-m", "kitscan", "--version"], cwd=REPO, capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), f"kitscan {__version__}")


if __name__ == "__main__":
    unittest.main()
