"""Opt-in: a kit-shaped PDF made by the real pdfkit 0.8.3 (tools/make_sample.js), read by kitscan.

  KITSCAN_PDFKIT_DIR=/folder/with/node_modules/pdfkit python3 -m unittest tests.test_live_pdfkit
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from kitscan.pdf import read_pdf
from kitscan.scan import META, NAME, PAGE, Options, scan
from kitscan.roots import Root

REPO = Path(__file__).resolve().parents[1]
PDFKIT = os.environ.get("KITSCAN_PDFKIT_DIR")


@unittest.skipUnless(PDFKIT and shutil.which("node"), "set KITSCAN_PDFKIT_DIR to a folder with pdfkit 0.8.3")
class RealPdfkit(unittest.TestCase):
    def test_kit_made_by_pdfkit(self):
        with tempfile.TemporaryDirectory() as tmp:
            pdf = Path(tmp) / "1Password Emergency Kit A3-TEST00-example-team.pdf"
            meta = Path(tmp) / "sample.json"
            env = dict(os.environ, NODE_PATH=str(Path(PDFKIT) / "node_modules"))
            subprocess.run(["node", str(REPO / "tools/make_sample.js"), str(pdf), str(meta)], env=env, check=True)
            key = json.loads(meta.read_text())["key"]
            raw = pdf.read_bytes()
            self.assertIn(b"/OnePasswordURL (onepassword://team-account/add?", raw)   # plain text in the file
            self.assertIn(key.encode(), raw)
            r = read_pdf(raw)
            self.assertEqual((r.meta_keys, r.page_keys, r.setup_links), ([key], [key], 1))
            self.assertEqual(r.producer, "PDFKit")
            result = scan([Root("Downloads", Path(tmp), False)], Options())
            self.assertEqual(result.findings[0].reasons[:3], [NAME, META, PAGE])


if __name__ == "__main__":
    unittest.main()
