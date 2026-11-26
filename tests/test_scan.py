import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from kitscan import files
from kitscan.roots import Root, default_roots
from kitscan.scan import BIG, LOCKED, META, NAME, ONLINE, PAGE, STUB, TEXT, Options, scan
from tests.helpers import fake_key, kit_pdf, plain_pdf


def snapshot(base: Path) -> dict[str, tuple[int, int]]:
    out = {}
    for folder, dirs, names in os.walk(base):
        for n in dirs + names:
            p = Path(folder) / n
            st = os.lstat(p)
            out[str(p)] = (st.st_size, st.st_mtime_ns)
    return out


class Scan(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        for d in ("Downloads", "Documents/taxes/2025", "Dropbox/backup", ".local/share/Trash/files"):
            (self.home / d).mkdir(parents=True)
        self.key = fake_key(40)

    def tearDown(self):
        for folder, dirs, names in os.walk(self.home):
            for n in dirs + names:
                try:
                    os.chmod(Path(folder) / n, 0o700)
                except OSError:
                    pass
        self.tmp.cleanup()

    def write(self, rel: str, data: bytes) -> Path:
        p = self.home / rel
        p.write_bytes(data)
        return p

    def run_scan(self, **kw):
        roots = default_roots(self.home, "Linux", {})
        return scan(roots, Options(**kw), roots)

    def test_finds_copies_across_folders_and_compares_them(self):
        self.write("Downloads/1Password Emergency Kit A3-TS3MH5-example.pdf", kit_pdf(self.key))
        self.write("Dropbox/backup/kit.pdf", kit_pdf(self.key))                 # renamed, still found
        self.write(".local/share/Trash/files/1Password Emergency Kit.pdf", kit_pdf(self.key))
        self.write("Documents/taxes/2025/notes.txt", f"1password secret key {self.key}\n".encode())
        self.write("Documents/report.pdf", plain_pdf())
        r = self.run_scan()
        by_name = {f.path.name: f for f in r.findings}
        self.assertEqual(set(by_name), {"1Password Emergency Kit A3-TS3MH5-example.pdf", "kit.pdf",
                                        "1Password Emergency Kit.pdf", "notes.txt"})
        self.assertEqual({k for f in r.findings for k in f.keys}, {self.key})
        self.assertEqual(by_name["kit.pdf"].reasons, [META, PAGE, "Setup Code link with the Secret Key"])
        self.assertTrue(by_name["kit.pdf"].synced)
        self.assertEqual(by_name["kit.pdf"].root.label, "Dropbox")
        self.assertEqual(by_name["1Password Emergency Kit.pdf"].root.label, "Trash")
        self.assertEqual(by_name["notes.txt"].reasons, [TEXT])
        self.assertEqual(r.errors, [])

    def test_nothing_is_written_or_changed(self):
        self.write("Downloads/1Password Emergency Kit.pdf", kit_pdf(self.key))
        self.write("Documents/a.txt", b"nothing")
        before = snapshot(self.home)
        self.run_scan()
        self.assertEqual(snapshot(self.home), before)

    def test_online_only_files_are_not_read_unless_asked(self):
        p = self.write("Dropbox/1Password Emergency Kit.pdf", kit_pdf(self.key))
        q = self.write("Dropbox/other.txt", self.key.encode())
        real_stat = os.stat
        targets = {os.path.realpath(p), os.path.realpath(q)}

        def fake_stat(path, *a, **kw):
            st = real_stat(path, *a, **kw)
            if os.path.realpath(path) in targets:
                st = os.stat_result(st)
                return mock.Mock(wraps=st, st_mode=st.st_mode, st_size=st.st_size, st_mtime=st.st_mtime,
                                 st_dev=st.st_dev, st_ino=st.st_ino, st_flags=files.SF_DATALESS,
                                 st_file_attributes=0)
            return st

        opened = []
        real_read = files.read_limited

        def spy(path, limit):
            opened.append(path)
            return real_read(path, limit)

        with mock.patch("kitscan.scan.os.stat", side_effect=fake_stat), \
                mock.patch("kitscan.files.read_limited", side_effect=spy):
            r = self.run_scan()
            self.assertEqual([f.reasons for f in r.findings], [[NAME, ONLINE]])
            self.assertEqual(r.findings[0].keys, [])
            self.assertNotIn(str(p), opened)
            self.assertNotIn(str(q), opened)
            self.assertEqual(r.not_downloaded, 2)
            r = self.run_scan(read_online_only=True)
            self.assertEqual({k for f in r.findings for k in f.keys}, {self.key})

    def test_icloud_placeholder(self):
        self.write("Downloads/.1Password Emergency Kit.pdf.icloud", b"bplist00 placeholder")
        r = self.run_scan()
        self.assertEqual(r.findings[0].reasons, [NAME, STUB])

    def test_size_limit(self):
        self.write("Downloads/1Password Emergency Kit.pdf", kit_pdf(self.key) + b"\n%" + b"x" * 4000)
        r = self.run_scan(max_bytes=1000)
        self.assertEqual(r.findings[0].reasons, [NAME, BIG])
        self.assertEqual(r.findings[0].keys, [])

    def test_encrypted_kit(self):
        self.write("Downloads/1Password Emergency Kit.pdf", kit_pdf(self.key, info=False, encrypt=True,
                                                                       page=False))
        self.write("Documents/bank statement.pdf", kit_pdf(None, info=False, page=False, encrypt=True))
        r = self.run_scan()
        self.assertEqual([f.reasons for f in r.findings], [[NAME, LOCKED]])   # other encrypted PDFs aren't listed

    @unittest.skipIf(os.geteuid() == 0, "root reads everything")
    def test_unreadable_file_is_reported_and_the_scan_goes_on(self):
        p = self.write("Downloads/1Password Emergency Kit.pdf", kit_pdf(self.key))
        self.write("Documents/k.txt", self.key.encode())
        os.chmod(p, 0)
        r = self.run_scan()
        self.assertEqual(len(r.errors), 1)
        self.assertEqual({f.path.name for f in r.findings}, {"1Password Emergency Kit.pdf", "k.txt"})

    def test_symlink_loops_and_skipped_folders(self):
        (self.home / "Documents/loop").symlink_to(self.home / "Documents")
        (self.home / "Documents/node_modules").mkdir()
        self.write("Documents/node_modules/1Password Emergency Kit.pdf", kit_pdf(self.key))
        (self.home / "Downloads/link.pdf").symlink_to(self.home / "Dropbox/backup")
        r = self.run_scan()
        self.assertEqual(r.findings, [])

    def test_overlapping_folders_are_scanned_once(self):
        self.write("Dropbox/backup/1Password Emergency Kit.pdf", kit_pdf(self.key))
        roots = [Root("Dropbox", self.home / "Dropbox", True), Root("backup", self.home / "Dropbox/backup", True)]
        r = scan(roots, Options(), roots)
        self.assertEqual(len(r.findings), 1)

    def test_a_single_file_given_by_path(self):
        p = self.write("Dropbox/backup/x.pdf", kit_pdf(self.key))
        known = default_roots(self.home, "Linux", {})
        r = scan([Root("given path", p, False)], Options(), known)
        self.assertEqual(r.findings[0].root.label, "Dropbox")
        self.assertTrue(r.findings[0].synced)

    def test_all_files_reads_unknown_extensions(self):
        self.write("Documents/keys.backup", f"{self.key}".encode())
        self.assertEqual(self.run_scan().findings, [])
        self.assertEqual(len(self.run_scan(all_files=True).findings), 1)


if __name__ == "__main__":
    unittest.main()
