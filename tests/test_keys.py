import unittest

from kitscan.keys import SECRET_ALPHABET, account_id, find_keys, fingerprint, mask, setup_links
from tests.helpers import fake_key, setup_link


class KeyPattern(unittest.TestCase):
    def test_alphabet_is_the_white_papers(self):
        # {2-9, A-H, J-N, P-T, V-Z}: 31 characters, so 26 of them carry slightly more than 128 bits
        self.assertEqual(len(SECRET_ALPHABET), 31)
        for c in "01IOU":
            self.assertNotIn(c, SECRET_ALPHABET)

    def test_white_paper_example(self):
        self.assertEqual(find_keys("An example might be A3-ASWWYB-798JRY-LJVD4-23DC2-86TVM-H43EB ."),
                         ["A3-ASWWYB-798JRY-LJVD4-23DC2-86TVM-H43EB"])

    def test_without_dashes_spaces_and_line_breaks(self):
        key = fake_key(1)
        bare = key.replace("-", "")
        self.assertEqual(find_keys(f"key={bare}&x"), [key])
        self.assertEqual(find_keys(key.replace("-", " ")), [key])
        self.assertEqual(find_keys(key.replace("-", "\n", 3)), [key])
        self.assertEqual(find_keys(key.replace("-", "‑")), [key])       # a no-break hyphen from a word processor
        self.assertEqual(find_keys(key.replace("-", "–")), [key])       # an en dash
        self.assertEqual(find_keys(key.replace("-", "--")), [])              # two separators: not the format

    def test_lower_case_is_normalised(self):
        key = fake_key(2)
        self.assertEqual(find_keys(key.lower()), [key])

    def test_each_key_once_in_order(self):
        a, b = fake_key(3), fake_key(4)
        self.assertEqual(find_keys(f"{a} {b} {a}"), [a, b])

    def test_excluded_characters_and_wrong_lengths_are_rejected(self):
        key = fake_key(5)
        parts = key.split("-")
        for bad in "01IOU":
            parts2 = parts[:]
            parts2[3] = bad + parts2[3][1:]
            self.assertEqual(find_keys("-".join(parts2)), [], bad)
        self.assertEqual(find_keys(key[:-1]), [])                              # one character short
        self.assertEqual(find_keys(key + "Q"), [])                             # glued to more text
        self.assertEqual(find_keys("X" + key), [])

    def test_lookalikes_are_not_keys(self):
        for text in ("A3-POSTER.pdf", "A3-size flyer, 297 x 420 mm", "Audi A3-2026 brochure",
                     "token A3BCDEFGHJKLMNPQRSTVWXYZ234567"):
            self.assertEqual(find_keys(text), [], text)

    def test_mask_and_fingerprint(self):
        key = fake_key(6, account="TS3MH5")
        self.assertEqual(mask(key), "A3-TS3MH5-******-*****-*****-*****-*****")
        self.assertEqual(mask(key, hide_id=True), "A3-******-******-*****-*****-*****-*****")
        self.assertEqual(account_id(key), "TS3MH5")
        self.assertRegex(fingerprint(key), r"^[0-9a-f]{10}$")
        self.assertEqual(fingerprint(key), fingerprint(key))
        self.assertNotEqual(fingerprint(key), fingerprint(fake_key(7, account="TS3MH5")))


class SetupLinks(unittest.TestCase):
    def test_team_account_link_carries_the_key(self):
        key = fake_key(8)
        self.assertEqual(setup_links(f"x {setup_link(key)} y"), (1, [key]))

    def test_sso_link_has_no_key(self):
        link = "onepassword://sso-account/add?email=a%40example.com&server=https%3A%2F%2Fexample.1password.com"
        self.assertEqual(setup_links(link), (1, []))


if __name__ == "__main__":
    unittest.main()
