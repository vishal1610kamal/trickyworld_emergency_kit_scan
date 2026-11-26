"""Walk the folders, look at each file, and record every copy of a Secret Key and every file named like a kit.

Nothing here writes, renames, deletes or uploads. Directory symlinks are not followed, each folder and file is
visited once even when default folders overlap, and online-only cloud files are judged by name alone unless the
caller asks for them to be read.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from . import files
from .keys import find_keys
from .pdf import read_pdf
from .roots import Root, place

# Reasons, as the report prints them.
NAME = "named like an Emergency Kit"
META = "Secret Key in the PDF's document properties"
LINK = "Setup Code link with the Secret Key"
PAGE = "Secret Key on the page"
TEXT = "Secret Key in the text"
ONLINE = "online-only cloud file: name checked, not downloaded"
STUB = "iCloud placeholder: name checked, not downloaded"
BIG = "over the size limit: name checked only"
LOCKED = "encrypted PDF: contents not checked"
UNREADABLE = "could not be read"
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".cache",
             ".npm", ".cargo", ".rustup", ".gradle", ".m2", "site-packages"}


@dataclass
class Options:
    max_bytes: int = 25 * 1024 * 1024
    read_online_only: bool = False
    all_files: bool = False          # read every file's content, not only the kinds that can hold a key


@dataclass
class Finding:
    path: Path
    root: Root | None
    reasons: list[str] = field(default_factory=list)
    keys: list[str] = field(default_factory=list)     # held in memory to compare copies; never printed
    typed_notes: int = 0
    size: int = 0
    modified: float = 0.0

    @property
    def synced(self) -> bool:
        return bool(self.root and self.root.synced)


@dataclass
class Result:
    findings: list[Finding] = field(default_factory=list)
    errors: list[tuple[Path, str]] = field(default_factory=list)
    files: int = 0
    folders: int = 0
    not_downloaded: int = 0


def _add(reasons: list[str], *new: str) -> None:
    for r in new:
        if r not in reasons:
            reasons.append(r)


def inspect_bytes(name: str, raw: bytes, opts: Options, depth: int = 0) -> tuple[list[str], list[str], int]:
    """(reasons, keys, typed notes) for one file's contents. `name` decides how it is read; archives and emails
    are opened one level deep, and what is inside them is reported with where it was found."""
    ext = os.path.splitext(name.lower())[1]
    reasons: list[str] = []
    keys: list[str] = []
    notes = 0

    def found(new_keys: list[str], reason: str) -> None:
        if new_keys:
            _add(reasons, reason)
            keys.extend(k for k in new_keys if k not in keys)

    if ext in files.PDF_EXT or raw[:1024].lstrip().startswith(b"%PDF-"):
        report = read_pdf(raw)
        found(report.meta_keys, META)
        found(report.page_keys, PAGE)
        if report.setup_links and (report.meta_keys or report.page_keys):
            _add(reasons, LINK)
        if report.encrypted and not keys:
            _add(reasons, LOCKED)
        notes = report.typed_notes
    elif ext in files.OFFICE_EXT:
        found(find_keys("\n".join(files.office_text(raw, opts.max_bytes))), TEXT)
    elif ext in files.MAIL_EXT and depth < 2:
        for part_name, payload in files.mail_parts(raw):
            r, k, n = inspect_bytes(part_name, payload, opts, depth + 1)
            label = f"in an email attachment ({part_name})" if part_name not in ("message.txt", "part.bin") \
                else "in an email"
            if files.kit_name(part_name):
                _add(reasons, f"{NAME} ({label})")
            for reason in r:
                _add(reasons, f"{reason} ({label})")
            keys.extend(x for x in k if x not in keys)
            notes += n
    elif ext in files.ZIP_EXT and depth < 2:
        for member, payload in files.zip_members(raw, opts.max_bytes):
            label = f"inside a zip: {member}"
            if files.kit_name(os.path.basename(member)):
                _add(reasons, f"{NAME} ({label})")
            if payload is None:
                continue
            r, k, n = inspect_bytes(member, payload, opts, depth + 1)
            for reason in r:
                _add(reasons, f"{reason} ({label})")
            keys.extend(x for x in k if x not in keys)
            notes += n
    elif ext in files.TEXT_EXT or opts.all_files or depth:
        found(find_keys(files.text_of(raw)), TEXT)
    return reasons, keys, notes


def inspect_file(path: Path, st: os.stat_result, opts: Options, root: Root | None) -> tuple[Finding | None, str | None]:
    """A Finding when the file is named like a kit or holds a Secret Key; else None. The second value is an
    error message when the file could not be read."""
    name = path.name
    finding = Finding(path, root, size=st.st_size, modified=st.st_mtime)
    stub = files.icloud_stub(name)
    if files.kit_name(stub or name):
        finding.reasons.append(NAME)
    ext = os.path.splitext((stub or name).lower())[1]
    wanted = opts.all_files or ext in files.CONTENT_EXT
    error = None
    if stub:
        if finding.reasons:
            finding.reasons.append(STUB)
    elif files.online_only(st) and not opts.read_online_only:
        if finding.reasons:
            finding.reasons.append(ONLINE)
    elif wanted and st.st_size > opts.max_bytes:
        if finding.reasons:
            finding.reasons.append(BIG)
    elif wanted:
        try:
            raw = files.read_limited(str(path), opts.max_bytes)
        except OSError as e:
            raw, error = None, f"{e.strerror or e}"
            if finding.reasons:
                finding.reasons.append(UNREADABLE)
        if raw is not None:
            reasons, keys, notes = inspect_bytes(name, raw, opts)
            _add(finding.reasons, *reasons)
            finding.keys = keys
            finding.typed_notes = notes
    # A file counts when it holds a key or is named like a kit; "encrypted" alone is not a finding.
    if finding.keys or any(r.startswith(NAME) for r in finding.reasons):
        return finding, error
    return None, error


def scan(paths: list[Root], opts: Options, known: list[Root] | None = None) -> Result:
    """Scan each folder (or single file) in `paths`. `known` are the default folders, used to say which one a file
    sits in when it was given by path."""
    result = Result()
    seen_dirs: set[tuple[int, int]] = set()
    seen_files: set[tuple[int, int]] = set()
    known = known or []

    def root_for(p: Path, given: Root) -> Root:
        if given.label != "given path":
            return given
        return place(p, known) or given

    def visit(p: Path, given: Root) -> None:
        try:
            st = os.stat(p, follow_symlinks=False)
        except OSError as e:
            result.errors.append((p, e.strerror or str(e)))
            return
        if not stat.S_ISREG(st.st_mode):
            return                                       # symlinks, sockets, devices: not followed or read
        ident = (st.st_dev, st.st_ino)
        if ident in seen_files and st.st_ino:
            return
        seen_files.add(ident)
        result.files += 1
        if files.online_only(st) and not opts.read_online_only:
            result.not_downloaded += 1
        finding, error = inspect_file(p, st, opts, root_for(p, given))
        if error:
            result.errors.append((p, error))
        if finding:
            result.findings.append(finding)

    for given in paths:
        top = Path(os.path.realpath(given.path))
        if top.is_file():
            visit(top, given)
            continue
        if not top.is_dir():
            result.errors.append((given.path, "not found"))
            continue

        def onerror(e: OSError) -> None:
            result.errors.append((Path(e.filename or top), e.strerror or str(e)))

        for folder, dirs, names in os.walk(top, topdown=True, onerror=onerror, followlinks=False):
            try:
                st = os.stat(folder)
                ident = (st.st_dev, st.st_ino)
            except OSError:
                ident = (0, 0)
            if ident in seen_dirs and ident != (0, 0):
                dirs[:] = []
                continue
            seen_dirs.add(ident)
            result.folders += 1
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            # map the walked (resolved) path back under the folder the user knows, for the report
            shown_folder = Path(given.path) / Path(folder).relative_to(top) if top != Path(given.path) else Path(folder)
            for name in sorted(names):
                visit_path = Path(folder) / name
                before = len(result.findings)
                visit(visit_path, given)
                if len(result.findings) > before:
                    result.findings[-1].path = shown_folder / name
    result.findings.sort(key=lambda f: str(f.path))
    return result
