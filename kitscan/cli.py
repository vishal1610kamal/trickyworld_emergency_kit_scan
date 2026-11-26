"""python3 -m kitscan [PATH ...]: the report a person reads, or JSON for a script. No full Secret Key is ever
printed: only the eight characters 1Password calls "known to us" (A3 and the Account ID) and a fingerprint."""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from pathlib import Path

from . import __version__
from .keys import account_id, fingerprint, mask
from .roots import Root, default_roots
from .scan import NAME, Options, Result, scan

EXPOSED_HINTS = ("in an email", "inside a zip")


def _shown(path: Path, home: Path) -> str:
    try:
        return "~" + os.sep + str(path.relative_to(home))
    except ValueError:
        return str(path)


def _where(f) -> str:
    if f.root is None:
        return "given path"
    return f"{f.root.label} ({'synced to the cloud' if f.root.synced else 'this computer only'})"


def _advice(result: Result) -> list[str]:
    keyed = [f for f in result.findings if f.keys]
    named_only = [f for f in result.findings if not f.keys]
    out = []
    risky = [f for f in keyed if f.synced or any(h in r for r in f.reasons for h in EXPOSED_HINTS)]
    if risky:
        out.append("A copy sits in a cloud-synced folder, an email or an archive, so it has left this computer. "
                   "If you can't rule out that someone else reached it, regenerate your Secret Key: sign in on "
                   "1Password.com, select your name > Manage Account > Regenerate Secret Key, and save the new "
                   "Emergency Kit somewhere safe. Then delete the old copies, including the cloud service's deleted "
                   "files and version history.")
    if keyed:
        out.append("Keep one printed Emergency Kit (write your account password on paper only), then delete the "
                   "digital copies you don't need and empty the Trash. If this computer may have had malware, "
                   "regenerate the Secret Key as well.")
    if any(f.typed_notes for f in keyed):
        out.append("At least one kit has text typed onto it. If that text is your account password, change the "
                   "password too (Manage Account > Change Password).")
    if named_only:
        out.append("Files named like a kit with no key found are photos, online-only copies, encrypted PDFs or "
                   "renamed files: open them yourself to check.")
    return out


def report_text(result: Result, roots: list[Root], hide_id: bool, home: Path) -> str:
    lines = [f"kitscan {__version__}: read-only. It read files; it wrote, moved and sent nothing.",
             f"Looked in: {', '.join(sorted({r.label for r in roots})) or 'nothing'}"
             f" ({result.folders} folders, {result.files} files).", ""]
    first_seen: dict[str, int] = {}
    for n, f in enumerate(result.findings, 1):
        lines.append(f"[{n}] {_shown(f.path, home)}")
        lines.append(f"    where: {_where(f)}")
        lines.append(f"    why:   {'; '.join(f.reasons)}")
        for key in f.keys:
            fp = fingerprint(key)
            again = f", same key as [{first_seen[fp]}]" if fp in first_seen else ""
            first_seen.setdefault(fp, n)
            lines.append(f"    key:   {mask(key, hide_id)}  (fingerprint {fp}{again})")
        if f.typed_notes:
            lines.append(f"    note:  {f.typed_notes} piece(s) of text typed onto this PDF, possibly a password")
        lines.append("")
    keys = {fingerprint(k) for f in result.findings for k in f.keys}
    copies = sum(1 for f in result.findings if f.keys)
    synced = sum(1 for f in result.findings if f.keys and f.synced)
    if result.findings:
        lines.append(f"Found {len(result.findings)} file(s): {copies} hold {len(keys)} distinct Secret Key(s), "
                     f"{synced} of them in cloud-synced folders; "
                     f"{len(result.findings) - copies} are only named like a kit.")
    else:
        lines.append("No Emergency Kit or Secret Key found in these places.")
    if result.not_downloaded:
        lines.append(f"{result.not_downloaded} online-only cloud file(s) were checked by name only "
                     "(--include-online-only reads them, which downloads them).")
    if result.errors:
        lines.append(f"{len(result.errors)} file(s) or folder(s) could not be read (first: "
                     f"{_shown(result.errors[0][0], home)}: {result.errors[0][1]}).")
    for a in _advice(result):
        lines.append("")
        lines.append("* " + a)
    lines += ["", "Not checked: photos or scans of a kit, the QR code image, and other computers, phones, email "
                  "accounts or cloud services you use."]
    return "\n".join(lines)


def report_json(result: Result, roots: list[Root], hide_id: bool, home: Path) -> str:
    def key_info(k: str) -> dict:
        return {"masked": mask(k, hide_id), "account_id": None if hide_id else account_id(k),
                "fingerprint": fingerprint(k)}
    return json.dumps({
        "version": __version__,
        "looked_in": [{"label": r.label, "path": str(r.path), "synced": r.synced} for r in roots],
        "folders": result.folders, "files": result.files, "not_downloaded": result.not_downloaded,
        "findings": [{"path": str(f.path), "where": f.root.label if f.root else None, "synced": f.synced,
                      "reasons": f.reasons, "named_like_kit": NAME in f.reasons,
                      "keys": [key_info(k) for k in f.keys], "typed_notes": f.typed_notes,
                      "size": f.size, "modified": f.modified} for f in result.findings],
        "errors": [{"path": str(p), "error": e} for p, e in result.errors],
        "advice": _advice(result),
    }, indent=1)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python3 -m kitscan",
        description="Find 1Password Emergency Kits and Secret-Key-shaped text on this computer. Read-only: it "
                    "writes nothing and sends nothing. Keys are shown masked.")
    ap.add_argument("paths", nargs="*", help="files or folders to scan instead of the default places")
    ap.add_argument("--json", action="store_true", help="print JSON (keys still masked)")
    ap.add_argument("--hide-id", action="store_true", help="mask the Account ID too, not only the secret part")
    ap.add_argument("--include-online-only", action="store_true",
                    help="also read cloud files that are kept online only (this downloads them)")
    ap.add_argument("--all-files", action="store_true", help="read every file, not only PDFs, text, Office, "
                                                             "email and zip files")
    ap.add_argument("--max-mb", type=float, default=25, help="skip reading files larger than this (default 25)")
    ap.add_argument("--list-roots", action="store_true", help="print the default places and exit")
    ap.add_argument("--version", action="version", version=f"kitscan {__version__}")
    args = ap.parse_args(argv)
    if args.max_mb <= 0:
        ap.error("--max-mb must be more than 0")

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    home = Path.home()
    known = default_roots(home, platform.system())
    if args.list_roots:
        for r in known:
            print(f"{r.label:32} {'synced ' if r.synced else 'local  '} {r.path}")
        return 0
    targets = [Root("given path", Path(p).expanduser(), False) for p in args.paths] if args.paths else known
    opts = Options(max_bytes=int(args.max_mb * 1024 * 1024), read_online_only=args.include_online_only,
                   all_files=args.all_files)
    result = scan(targets, opts, known)
    shown_roots = targets if args.paths else known
    print(report_json(result, shown_roots, args.hide_id, home) if args.json
          else report_text(result, shown_roots, args.hide_id, home))
    return 1 if result.findings else 0
