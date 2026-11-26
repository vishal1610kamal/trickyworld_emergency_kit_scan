import os
import types
import unittest

from kitscan import files
from kitscan.keys import find_keys
from kitscan.scan import Options, inspect_bytes
from tests.helpers import docx, eml, fake_key, kit_pdf, xlsx, zip_of


class KitNames(unittest.TestCase):
    def test_names_1password_gives_the_kit_in_each_language(self):
        for name in ("1Password Emergency Kit.pdf",                    # en, de, nl, ja, ko, zh
                     "Emergency Kit de 1Password.pdf",                 # es
                     "Emergency Kit 1Password.pdf",                    # fr, it, ru
                     "Emergency Kit do 1Password.pdf",                 # pt-BR
                     "1Password Emergency Kit A3-TS3MH5-example.pdf",  # family and team accounts
                     "1Password Emergency Kit (1).pdf",                # a second download
                     "1Password-Emergency-Kit-A3-TS3MH5-my.pdf",       # how upload sites rename it
                     "1password_emergency_kit_old.pdf"):
            self.assertTrue(files.kit_name(name), name)

    def test_other_emergency_kits_are_not_flagged(self):
        for name in ("Earthquake emergency kit.pdf", "1Password invoice.pdf", "A3-POSTER.pdf",
                     "emergency-kit-checklist.docx"):
            self.assertFalse(files.kit_name(name), name)

    def test_icloud_placeholder_name(self):
        self.assertEqual(files.icloud_stub(".1Password Emergency Kit.pdf.icloud"), "1Password Emergency Kit.pdf")
        self.assertIsNone(files.icloud_stub("1Password Emergency Kit.pdf"))


class OnlineOnly(unittest.TestCase):
    def test_macos_dataless_and_windows_recall_attributes(self):
        self.assertTrue(files.online_only(types.SimpleNamespace(st_flags=files.SF_DATALESS)))
        self.assertTrue(files.online_only(types.SimpleNamespace(st_file_attributes=0x00400000)))
        self.assertTrue(files.online_only(types.SimpleNamespace(st_file_attributes=0x00001000)))
        self.assertFalse(files.online_only(types.SimpleNamespace(st_flags=0x20)))     # an ordinary flag
        self.assertFalse(files.online_only(os.stat(__file__)))


class Readers(unittest.TestCase):
    opts = Options()

    def test_text_encodings(self):
        key = fake_key(30)
        for raw in (f"secret: {key}\n".encode(), f"﻿{key}".encode("utf-8"),
                    f"{key}".encode("utf-16"), f"note {key}".encode("utf-16-le")):
            self.assertEqual(find_keys(files.text_of(raw)), [key], raw[:6])

    def test_word_splits_text_into_runs(self):
        key = fake_key(31)
        reasons, keys, _ = inspect_bytes("notes.docx", docx(["Secret Key: ", key[:9], key[9:20], key[20:]]),
                                         self.opts)
        self.assertEqual(keys, [key])

    def test_spreadsheet_cell(self):
        key = fake_key(32)
        _, keys, _ = inspect_bytes("passwords.xlsx", xlsx(["1Password", key]), self.opts)
        self.assertEqual(keys, [key])

    def test_kit_emailed_to_yourself(self):
        key = fake_key(33)
        reasons, keys, _ = inspect_bytes("Fwd kit.eml", eml(kit_pdf(key)), self.opts)
        self.assertEqual(keys, [key])
        self.assertIn("named like an Emergency Kit (in an email attachment (1Password Emergency Kit.pdf))",
                      reasons)
        self.assertTrue(any("document properties" in r for r in reasons))

    def test_key_pasted_in_an_email_body(self):
        key = fake_key(34)
        _, keys, _ = inspect_bytes("note.eml", eml(None, body=f"my key {key}"), self.opts)
        self.assertEqual(keys, [key])

    def test_kit_inside_a_zip_backup(self):
        key = fake_key(35)
        raw = zip_of({"backup/1Password Emergency Kit.pdf": kit_pdf(key), "backup/readme.txt": b"hi"})
        reasons, keys, _ = inspect_bytes("backup.zip", raw, self.opts)
        self.assertEqual(keys, [key])
        self.assertIn("named like an Emergency Kit (inside a zip: backup/1Password Emergency Kit.pdf)", reasons)

    def test_zip_members_over_the_limit_are_named_not_read(self):
        key = fake_key(36)
        raw = zip_of({"1Password Emergency Kit.pdf": kit_pdf(key) + b"\x00" * 5000})
        reasons, keys, _ = inspect_bytes("b.zip", raw, Options(max_bytes=2000))
        self.assertEqual(keys, [])
        self.assertTrue(any(r.startswith("named like an Emergency Kit") for r in reasons))

    def test_corrupt_containers_are_harmless(self):
        for name in ("x.docx", "x.zip", "x.eml", "x.pdf"):
            self.assertEqual(inspect_bytes(name, b"PK\x03\x04 not really", self.opts)[1], [])


if __name__ == "__main__":
    unittest.main()
