"""Where kitscan looks by default: where a downloaded kit lands, where deleted files wait, and the folders cloud
services sync. 1Password's own help pages send people to two of them: "look in your Downloads folder for a PDF
file named '1Password Emergency Kit'", and "Save it to your personal cloud storage"."""
from __future__ import annotations

import os
import string
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Root:
    label: str
    path: Path
    synced: bool          # a cloud service keeps a copy of everything in it


LOCAL = ("Downloads", "Desktop", "Documents")

# Folder names in the home folder, by service.
_HOME_CLOUD = [
    ("Dropbox", ("Dropbox", "Dropbox (Personal)", "Dropbox (Business)")),
    ("OneDrive", ("OneDrive",)),
    ("Google Drive", ("Google Drive", "GoogleDrive", "My Drive")),
    ("iCloud Drive", ("iCloudDrive", "iCloud Drive")),
    ("Box", ("Box", "Box Sync")),
    ("pCloud", ("pCloudDrive", "pCloud Drive")),
    ("MEGA", ("MEGA", "MEGAsync")),
    ("Nextcloud", ("Nextcloud",)),
    ("ownCloud", ("ownCloud",)),
    ("Sync.com", ("Sync",)),
    ("Synology Drive", ("SynologyDrive",)),
    ("Proton Drive", ("Proton Drive",)),
    ("Tresorit", ("Tresorit",)),
    ("Yandex Disk", ("Yandex.Disk",)),
]
# macOS keeps File Provider folders in ~/Library/CloudStorage/<Service>-<account>.
_CLOUDSTORAGE = [("Dropbox", "Dropbox"), ("OneDrive", "OneDrive"), ("Google Drive", "GoogleDrive"),
                 ("Box", "Box"), ("pCloud", "pCloud"), ("Proton Drive", "ProtonDrive"), ("MEGA", "MEGA"),
                 ("Nextcloud", "Nextcloud"), ("Synology Drive", "SynologyDrive")]


def default_roots(home: Path, system: str, env: dict[str, str] | None = None) -> list[Root]:
    """The default folders that exist on this machine, each once. `system` is platform.system()."""
    env = dict(os.environ if env is None else env)
    found: list[Root] = []

    def add(label: str, path: Path | str, synced: bool) -> None:
        p = Path(path)
        if p.is_dir() and all(r.path != p for r in found):
            found.append(Root(label, p, synced))

    for name in LOCAL:
        add(name, home / name, False)

    if system == "Darwin":
        add("Trash", home / ".Trash", False)
        icloud = home / "Library" / "Mobile Documents" / "com~apple~CloudDocs"
        add("iCloud Drive", icloud, True)
        storage = home / "Library" / "CloudStorage"
        if storage.is_dir():
            for entry in sorted(storage.iterdir()):
                for label, prefix in _CLOUDSTORAGE:
                    if entry.name == prefix or entry.name.startswith(prefix + "-"):
                        add(label, entry, True)
        add("Apple Mail downloads", home / "Library" / "Containers" / "com.apple.mail" / "Data" / "Library"
            / "Mail Downloads", False)
    elif system == "Windows":
        for var in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
            if env.get(var):
                add("OneDrive", env[var], True)
        for letter in string.ascii_uppercase[3:]:          # Google Drive for desktop mounts a drive, G: by default
            add("Google Drive", f"{letter}:\\My Drive", True)
        drive = env.get("SystemDrive", "C:")
        add("Recycle Bin", f"{drive}\\$Recycle.Bin", False)
    else:
        data_home = Path(env.get("XDG_DATA_HOME") or home / ".local" / "share")
        add("Trash", data_home / "Trash" / "files", False)

    for label, names in _HOME_CLOUD:
        for name in names:
            add(label, home / name, True)
    for entry in sorted(home.glob("OneDrive - *")):         # work or school OneDrive: "OneDrive - Contoso"
        add("OneDrive", entry, True)
    # A folder that really lives inside a synced one (macOS "Desktop & Documents" in iCloud, a symlink into
    # Dropbox) is synced too.
    synced = [(r, Path(os.path.realpath(r.path))) for r in found if r.synced]
    for i, r in enumerate(found):
        if r.synced:
            continue
        real = Path(os.path.realpath(r.path))
        for cloud, cloud_real in synced:
            if real == cloud_real or cloud_real in real.parents:
                found[i] = Root(f"{r.label} (synced by {cloud.label})", r.path, True)
                break
    return found


def place(path: Path, roots: list[Root]) -> Root | None:
    """The innermost default folder that holds `path`, to say where a file found by path sits."""
    real = Path(os.path.realpath(path))
    best, depth = None, -1
    for r in roots:
        top = Path(os.path.realpath(r.path))
        if (real == top or top in real.parents) and len(top.parts) > depth:
            best, depth = r, len(top.parts)
    return best
