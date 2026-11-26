import unittest
import zlib

from kitscan.pdf import MAX_INFLATE, MAX_STRING, read_pdf, string_groups
from tests.helpers import fake_key, kit_pdf, plain_pdf


class EmergencyKitLayout(unittest.TestCase):
    """The kit as 1Password's web app writes it (PDFKit 0.8.3), and as other programs leave it."""

    def test_web_app_kit_holds_the_key_twice(self):
        key = fake_key(10)
        r = read_pdf(kit_pdf(key))
        self.assertEqual(r.meta_keys, [key])        # /OnePasswordURL in the document properties
        self.assertEqual(r.page_keys, [key])        # Courier-Bold hex string in the compressed page
        self.assertEqual(r.setup_links, 1)
        self.assertEqual(r.producer, "PDFKit")
        self.assertFalse(r.encrypted)
        self.assertEqual(r.typed_notes, 0)

    def test_key_blacked_out_on_the_page_is_still_in_the_properties(self):
        key = fake_key(11)
        r = read_pdf(kit_pdf(key, page=False))
        self.assertEqual((r.meta_keys, r.page_keys), ([key], []))

    def test_page_only(self):
        key = fake_key(12)
        r = read_pdf(kit_pdf(key, info=False))
        self.assertEqual((r.meta_keys, r.page_keys, r.setup_links), ([], [key], 0))

    def test_uncompressed_literal_strings(self):
        key = fake_key(13)
        r = read_pdf(kit_pdf(key, info=False, compress=False, hexed=False))
        self.assertEqual(r.page_keys, [key])

    def test_key_split_across_text_operators(self):
        key = fake_key(14)
        for hexed in (True, False):
            r = read_pdf(kit_pdf(key, info=False, split=7, hexed=hexed))
            self.assertEqual(r.page_keys, [key], hexed)

    def test_other_filters(self):
        key = fake_key(15)
        for f in ("ahx+flate", "a85"):
            r = read_pdf(kit_pdf(key, info=False, filters=f))
            self.assertEqual(r.page_keys, [key], f)

    def test_utf16_document_properties(self):
        key = fake_key(16)
        r = read_pdf(kit_pdf(key, page=False, utf16_info=True))
        self.assertEqual(r.meta_keys, [key])
        self.assertEqual(r.setup_links, 1)

    def test_properties_packed_in_a_compressed_object_stream(self):
        key = fake_key(17)
        r = read_pdf(kit_pdf(key, page=False, info_in_objstm=True))
        self.assertEqual(r.meta_keys, [key])

    def test_encrypted_pdf_is_flagged(self):
        r = read_pdf(kit_pdf(fake_key(18), info=False, encrypt=True))
        self.assertTrue(r.encrypted)

    def test_typed_notes_are_counted_never_returned(self):
        key = fake_key(19)
        r = read_pdf(kit_pdf(key, freetext="hunter2-correct-horse"))
        self.assertEqual(r.typed_notes, 1)
        r = read_pdf(kit_pdf(key, filled_field="hunter2-correct-horse"))
        self.assertEqual(r.typed_notes, 1)
        self.assertNotIn("hunter2", repr(r))

    def test_ordinary_pdf_has_nothing(self):
        r = read_pdf(plain_pdf())
        self.assertEqual((r.meta_keys, r.page_keys, r.setup_links, r.typed_notes), ([], [], 0, 0))
        self.assertEqual(r.producer, "LibreOffice")


class Robustness(unittest.TestCase):
    def test_corrupt_stream_is_counted_not_fatal(self):
        key = fake_key(20)
        raw = kit_pdf(key)
        start = raw.index(b"stream\n") + len(b"stream\n")
        broken = raw[:start] + b"\x00garbage-not-zlib" + raw[start + 17:]
        r = read_pdf(broken)
        self.assertEqual(r.meta_keys, [key])        # the properties are still read
        self.assertEqual(r.unread_streams, 1)

    def test_decompression_bomb_is_capped(self):
        bomb = zlib.compress(b"\x00" * (MAX_INFLATE + 4 * 1024 * 1024), 9)
        raw = (b"%%PDF-1.4\n1 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(bomb) + bomb
               + b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n")
        r = read_pdf(raw)                           # returns; reads at most MAX_INFLATE bytes
        self.assertEqual(r.page_keys, [])

    def test_truncated_file(self):
        key = fake_key(21)
        raw = kit_pdf(key)
        r = read_pdf(raw[: len(raw) // 2])
        self.assertIsInstance(r.meta_keys, list)

    def test_binary_streams_are_skipped_and_stray_brackets_cost_little(self):
        import random
        import time
        noise = random.Random(7).randbytes(3 * 1024 * 1024).replace(b")", b"(")   # many '(' and no ')'
        image = zlib.compress(noise)
        key = fake_key(22)
        raw = kit_pdf(key)
        raw = raw.replace(b"%%EOF", b"20 0 obj\n<< /Subtype /Image /Length %d /Filter /FlateDecode >>\nstream\n"
                          % len(image) + image + b"\nendstream\nendobj\n%%EOF")
        t = time.perf_counter()
        r = read_pdf(raw)
        self.assertLess(time.perf_counter() - t, 5)
        self.assertEqual(r.page_keys, [key])
        t = time.perf_counter()
        groups = string_groups(b"(" + noise)                           # an unclosed "string" over the limit
        self.assertLess(time.perf_counter() - t, 5)
        self.assertTrue(all(len(g) <= MAX_STRING for g in groups))

    def test_string_groups_handles_escapes_nesting_and_arrays(self):
        groups = string_groups(rb"[(A3-) -12 (AB\(C\)1) 0] TJ (x\\y) Tj <414243> Tj (\101\102) Tj << /K (v) >>")
        self.assertEqual(groups, [b"A3-AB(C)1", b"x\\y", b"ABC", b"AB", b"v"])


if __name__ == "__main__":
    unittest.main()
