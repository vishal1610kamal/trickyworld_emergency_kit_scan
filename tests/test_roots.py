import os
import tempfile
import unittest
from pathlib import Path

from kitscan.roots import default_roots, place


def tree(base: Path, dirs: list[str]) -> None:
    for d in dirs:
        (base / d).mkdir(parents=True, exist_ok=True)


class DefaultRoots(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def labels(self, roots):
        return {(r.label, r.synced) for r in roots}

    def test_linux(self):
        tree(self.home, ["Downloads", "Documents", "Dropbox", ".local/share/Trash/files", "Nextcloud"])
        roots = default_roots(self.home, "Linux", {})
        self.assertEqual(self.labels(roots), {("Downloads", False), ("Documents", False), ("Trash", False),
                                              ("Dropbox", True), ("Nextcloud", True)})

    def test_macos_cloudstorage_icloud_mail_and_trash(self):
        tree(self.home, ["Downloads", "Desktop", ".Trash", "Library/Mobile Documents/com~apple~CloudDocs",
                         "Library/CloudStorage/GoogleDrive-someone@example.com", "Library/CloudStorage/OneDrive-Personal",
                         "Library/CloudStorage/Dropbox", "Library/CloudStorage/SomethingElse",
                         "Library/Containers/com.apple.mail/Data/Library/Mail Downloads"])
        roots = default_roots(self.home, "Darwin", {})
        self.assertEqual(self.labels(roots), {("Downloads", False), ("Desktop", False), ("Trash", False),
                                              ("iCloud Drive", True), ("Google Drive", True), ("OneDrive", True),
                                              ("Dropbox", True), ("Apple Mail downloads", False)})

    def test_documents_kept_in_icloud_counts_as_synced(self):
        icloud = self.home / "Library/Mobile Documents/com~apple~CloudDocs"
        tree(self.home, ["Library/Mobile Documents/com~apple~CloudDocs/Documents"])
        os.symlink(icloud / "Documents", self.home / "Documents")
        roots = {r.label: r for r in default_roots(self.home, "Darwin", {})}
        self.assertTrue(roots["Documents (synced by iCloud Drive)"].synced)

    def test_windows_onedrive_from_environment(self):
        tree(self.home, ["Downloads", "OneDrive - Contoso", "Personal OneDrive"])
        env = {"OneDriveConsumer": str(self.home / "Personal OneDrive"),
               "OneDriveCommercial": str(self.home / "OneDrive - Contoso"), "SystemDrive": str(self.home / "nope")}
        roots = default_roots(self.home, "Windows", env)
        self.assertEqual(self.labels(roots), {("Downloads", False), ("OneDrive", True)})
        self.assertEqual(sum(r.label == "OneDrive" for r in roots), 2)

    def test_missing_folders_are_skipped_and_each_listed_once(self):
        tree(self.home, ["Downloads"])
        roots = default_roots(self.home, "Linux", {})
        self.assertEqual([r.label for r in roots], ["Downloads"])

    def test_place_picks_the_innermost_folder(self):
        tree(self.home, ["Dropbox/Documents"])
        roots = default_roots(self.home, "Linux", {})
        f = self.home / "Dropbox/Documents/x.pdf"
        self.assertEqual(place(f, roots).label, "Dropbox")
        self.assertIsNone(place(Path("/somewhere/else.pdf"), roots))


if __name__ == "__main__":
    unittest.main()
