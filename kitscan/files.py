"""File names, cloud placeholders and the readers for each kind of file kitscan opens.

Kit names come from 1Password's web app (its string tables on app.1password.com, 26 November 2026): the PDF is
saved as "1Password Emergency Kit" in English, German, Dutch, Japanese, Korean and Chinese, "Emergency Kit de
1Password" in Spanish, "Emergency Kit 1Password" in French, Italian and Russian and "Emergency Kit do 1Password"
in Brazilian Portuguese. Family and team accounts get "<name> A3-XXXXXX-<sign-in name>.pdf".
"""
from __future__ import annotations

import email
import email.policy
import io
import os
import re
import zipfile

KIT_NAME_RE = re.compile(r"1\s*password.*emergency[\s._-]*kit|emergency[\s._-]*kit.*1\s*password", re.I)
ICLOUD_STUB_RE = re.compile(r"^\.(?P<name>.+)\.icloud$", re.I)

PDF_EXT = {".pdf"}
TEXT_EXT = {".txt", ".text", ".md", ".markdown", ".rtf", ".csv", ".tsv", ".json", ".xml", ".html", ".htm",
            ".log", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".toml", ".env", ".tex", ".note", ".notes", ".enex"}
OFFICE_EXT = {".docx", ".docm", ".dotx", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods", ".odp"}
MAIL_EXT = {".eml"}
ZIP_EXT = {".zip"}
CONTENT_EXT = PDF_EXT | TEXT_EXT | OFFICE_EXT | MAIL_EXT | ZIP_EXT

# Files a cloud client keeps online and downloads when something reads them. kitscan checks their names only,
# unless asked to read them: reading one would make the client download it.
SF_DATALESS = 0x40000000                              # macOS: a dataless (online-only) file
WIN_ONLINE_ONLY = 0x00400000 | 0x00040000 | 0x00001000  # RECALL_ON_DATA_ACCESS, RECALL_ON_OPEN, OFFLINE

MAX_ZIP_MEMBERS = 5000


def kit_name(name: str) -> bool:
    """Named the way 1Password names an Emergency Kit, in any of its languages, renamed copies included."""
    return bool(KIT_NAME_RE.search(name))


def icloud_stub(name: str) -> str | None:
    """The real name behind an iCloud placeholder (".Report.pdf.icloud" stands for "Report.pdf")."""
    m = ICLOUD_STUB_RE.match(name)
    return m.group("name") if m else None


def online_only(st: os.stat_result) -> bool:
    flags = getattr(st, "st_flags", 0) or 0
    attributes = getattr(st, "st_file_attributes", 0) or 0
    return bool(flags & SF_DATALESS or attributes & WIN_ONLINE_ONLY)


def read_limited(path: str, limit: int) -> bytes | None:
    """The file's bytes, or None when it is larger than `limit`. Opened read-only, and on Linux without
    updating its access time when the system allows that."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    fd = None
    for extra in (getattr(os, "O_NOATIME", 0), 0):
        try:
            fd = os.open(path, flags | extra)
            break
        except PermissionError:
            if not extra:
                raise
    with os.fdopen(fd, "rb") as f:
        data = f.read(limit + 1)
    return None if len(data) > limit else data


def text_of(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", "replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    if raw[:2000].count(b"\x00") > len(raw[:2000]) // 4:   # UTF-16 without a byte-order mark
        return raw.decode("utf-16-le" if raw[1:2] == b"\x00" else "utf-16-be", "replace")
    return raw.decode("utf-8", "replace")


def _zip(raw: bytes) -> zipfile.ZipFile | None:
    try:
        return zipfile.ZipFile(io.BytesIO(raw))
    except (zipfile.BadZipFile, ValueError, OSError):
        return None


def office_text(raw: bytes, limit: int) -> list[str]:
    """The text of a Word, Excel, PowerPoint or OpenDocument file: each XML part with its tags removed, both run
    together (Word splits a line into runs) and with spaces."""
    z = _zip(raw)
    if z is None:
        return []
    out, total = [], 0
    with z:
        for info in z.infolist()[:MAX_ZIP_MEMBERS]:
            if not info.filename.endswith(".xml") or info.file_size > limit or total + info.file_size > limit:
                continue
            total += info.file_size
            try:
                xml = z.read(info).decode("utf-8", "replace")
            except (zipfile.BadZipFile, OSError, RuntimeError, EOFError):
                continue
            xml = re.sub(r"<(w:tab|w:br|text:tab|text:line-break|a:br)\b[^>]*/>", " ", xml)
            out += [re.sub(r"<[^>]+>", "", xml), re.sub(r"<[^>]+>", " ", xml)]
    return out


def mail_parts(raw: bytes) -> list[tuple[str, bytes]]:
    """(file name, bytes) for each part of a saved email (.eml): its text and its attachments, decoded."""
    try:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
    except Exception:                                   # a malformed message is skipped, not fatal
        return []
    out = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            continue
        name = part.get_filename() or ("message.txt" if part.get_content_maintype() == "text" else "part.bin")
        if part.get_content_type() == "application/pdf" and not name.lower().endswith(".pdf"):
            name += ".pdf"
        out.append((name, payload))
    return out


def zip_members(raw: bytes, limit: int) -> list[tuple[str, bytes | None]]:
    """(name, bytes) for each file in a zip archive; bytes is None when the file is over `limit` or can't be read
    (an encrypted member, say). The sizes the archive declares are checked before anything is unpacked."""
    z = _zip(raw)
    if z is None:
        return []
    out, total = [], 0
    with z:
        for info in z.infolist()[:MAX_ZIP_MEMBERS]:
            if info.is_dir():
                continue
            data = None
            if info.file_size <= limit and total + info.file_size <= limit:
                try:
                    data = z.read(info)
                    total += len(data)
                except (zipfile.BadZipFile, OSError, RuntimeError, EOFError, NotImplementedError):
                    data = None
            out.append((info.filename, data))
    return out
