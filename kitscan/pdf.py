"""What a PDF holds, read without a PDF library: enough to find a Secret Key in an Emergency Kit.

1Password's web app builds the kit with PDFKit 0.8 (the "ek" script it loads from app.1password.com):
- the Secret Key is drawn in Courier-Bold, which PDFKit writes as a hex string in a compressed page stream;
- the document information holds /OnePasswordURL, the Setup Code's link
  (onepassword://team-account/add?email=...&key=<Secret Key>&server=...), as plain, uncompressed text;
- the same link is drawn as the QR code, an image this module can't read.
Programs that re-save a kit (Preview, Acrobat, "print to PDF") may move those parts into compressed object
streams or UTF-16 strings, so those are read too. Everything here only reads bytes it is given.
"""
from __future__ import annotations

import base64
import binascii
import re
import zlib
from dataclasses import dataclass, field

from .keys import find_keys, setup_links

MAX_INFLATE = 32 * 1024 * 1024      # all streams of one file together; a decompression bomb stops here
MAX_STRING = 1024 * 1024            # a PDF string longer than this is binary data, not text

_STREAM_RE = re.compile(rb"(?<!end)stream\r?\n")
_OBJ_RE = re.compile(rb"\d+\s+\d+\s+obj\b")
_FILTER_RE = re.compile(rb"/Filter\s*(\[[^\]]*\]|/[A-Za-z0-9]+)")
_NAME_RE = re.compile(rb"/([A-Za-z0-9]+)")
_META_TYPE_RE = re.compile(rb"/Type\s*/(ObjStm|Metadata|XRef)\b")
_INLINE_IMAGE_RE = re.compile(rb"\bBI\b.*?\bID\s.*?\sEI\b", re.S)
_SPECIAL_RE = re.compile(rb"[(<\[\]%]")
_LITERAL_SPECIAL_RE = re.compile(rb"[\\()]")
# Streams with no text to read: images, embedded font programs, colour profiles, cross-reference data and
# attached files. Their decoded bytes are binary and only slow the search down.
_BINARY_STREAM_RE = re.compile(rb"/Subtype\s*/(?:Image|Type1C|CIDFontType0C|OpenType)\b|/Length[123]\s"
                               rb"|/Type\s*/(?:XRef|EmbeddedFile)\b|/Alternate\s*/")
_TEXT_OBJECT_RE = re.compile(rb"\bBT\b(.*?)\bET\b", re.S)
_FREETEXT_RE = re.compile(rb"/Subtype\s*/FreeText\b")
_TX_VALUE_RE = re.compile(rb"/FT\s*/Tx\b[^>]*?/V\s*(\((?:\\.|[^\\)])+\)|<[0-9A-Fa-f\s]+>)", re.S)
_PRODUCER_RE = re.compile(rb"/Producer\s*\(((?:\\.|[^\\)])*)\)")
_ESCAPES = {ord("n"): b"\n", ord("r"): b"\r", ord("t"): b"\t", ord("b"): b"\b", ord("f"): b"\f",
            ord("("): b"(", ord(")"): b")", ord("\\"): b"\\"}


@dataclass
class PdfReport:
    meta_keys: list[str] = field(default_factory=list)    # in the document properties or other dictionaries
    page_keys: list[str] = field(default_factory=list)    # in what the pages draw
    setup_links: int = 0                                  # Setup Code links (onepassword://.../add?...)
    encrypted: bool = False                               # an encrypted PDF: its strings can't be read here
    typed_notes: int = 0                                  # FreeText notes and filled text fields
    producer: str | None = None
    unread_streams: int = 0                               # compressed streams that failed to decode


def _literal(data: bytes, i: int) -> tuple[bytes, int]:
    """The PDF literal string starting at data[i] == '(' and the index after it (escapes, nesting). A "string"
    longer than MAX_STRING is binary data that happens to hold a '(': it is dropped, and reading goes on after
    the part already read, so a run of stray brackets costs one pass, not one pass each."""
    out, depth, i, n = bytearray(), 1, i + 1, len(data)
    while i < n:
        m = _LITERAL_SPECIAL_RE.search(data, i)
        if not m:                                       # never closed: malformed, not text
            return b"", n
        j = m.start()
        out += data[i:j]
        c = data[j]
        i = j + 1
        if c == 0x5C:                                   # backslash
            if i >= n:
                break
            c2 = data[i]
            if c2 in _ESCAPES:
                out += _ESCAPES[c2]
                i += 1
            elif c2 in (0x0D, 0x0A):                    # a line continuation
                i += 1
                if c2 == 0x0D and i < n and data[i] == 0x0A:
                    i += 1
            elif 0x30 <= c2 <= 0x37:                    # up to three octal digits
                k = i
                while k < n and k < i + 3 and 0x30 <= data[k] <= 0x37:
                    k += 1
                out.append(int(data[i:k], 8) & 0xFF)
                i = k
            else:
                out.append(c2)
                i += 1
        elif c == 0x28:
            depth += 1
            out.append(c)
        else:                                           # ')'
            depth -= 1
            if depth == 0:
                break
            out.append(c)
        if len(out) > MAX_STRING:
            return b"", i
    return (bytes(out), i) if depth == 0 else (b"", n)


def _hex(data: bytes, i: int) -> tuple[bytes, int]:
    """The PDF hex string starting at data[i] == '<' (not '<<') and the index after it."""
    end = data.find(b">", i + 1)
    end = len(data) if end < 0 else end
    digits = re.sub(rb"[^0-9A-Fa-f]", b"", data[i + 1:end])
    if len(digits) % 2:
        digits += b"0"
    try:
        return binascii.unhexlify(digits), end + 1
    except binascii.Error:
        return b"", end + 1


def string_groups(data: bytes) -> list[bytes]:
    """Strings in PDF syntax, in order: each array's strings joined (a TJ array is one run of text), each string
    outside an array on its own. Dictionaries (<< >>) are walked into, so their strings count too."""
    data = _INLINE_IMAGE_RE.sub(b" ", data)
    groups: list[bytes] = []
    array: list[bytes] | None = None
    depth = 0
    i, n = 0, len(data)
    while i < n:
        m = _SPECIAL_RE.search(data, i)                 # jump to the next ( < [ ] or %
        if not m:
            break
        i = m.start()
        c = data[i]
        if c == 0x28:                                   # (
            s, i = _literal(data, i)
        elif c == 0x3C:                                 # <
            if i + 1 < n and data[i + 1] == 0x3C:       # << starts a dictionary
                i += 2
                continue
            s, i = _hex(data, i)
        elif c == 0x5B:                                 # [
            depth += 1
            if depth == 1:
                array = []
            i += 1
            continue
        elif c == 0x5D:                                 # ]
            if depth:
                depth -= 1
                if depth == 0 and array is not None:
                    if array:
                        groups.append(b"".join(array))
                    array = None
            i += 1
            continue
        elif c == 0x25:                                 # % comment, to the end of the line
            j = data.find(b"\n", i)
            i = n if j < 0 else j + 1
            continue
        else:
            i += 1
            continue
        if not s:
            continue
        if array is not None:
            array.append(s)
        else:
            groups.append(s)
    if array:
        groups.append(b"".join(array))
    return groups


def decode_text(s: bytes) -> str:
    """A PDF string as text: UTF-16 when it starts with a byte-order mark, else one byte per character."""
    if s.startswith(b"\xfe\xff"):
        return s[2:].decode("utf-16-be", "replace")
    if s.startswith(b"\xff\xfe"):
        return s[2:].decode("utf-16-le", "replace")
    return s.decode("latin-1")


def _filters(dictionary: bytes) -> list[str]:
    m = _FILTER_RE.search(dictionary)
    return [x.decode() for x in _NAME_RE.findall(m.group(1))] if m else []


def _inflate(data: bytes, budget: int) -> bytes | None:
    for wbits, skip in ((zlib.MAX_WBITS, 0), (-zlib.MAX_WBITS, 2)):     # zlib, then raw deflate past the header
        try:
            return zlib.decompressobj(wbits).decompress(data[skip:], max(budget, 0))
        except zlib.error:
            continue
    return None


def decode_stream(dictionary: bytes, data: bytes, budget: int) -> bytes | None:
    """The stream's data with its filters undone, or None for a filter this module doesn't read (images)."""
    for name in _filters(dictionary):
        if name in ("FlateDecode", "Fl"):
            data = _inflate(data, budget)
        elif name in ("ASCIIHexDecode", "AHx"):
            data = _hex(b"<" + data.split(b">")[0] + b">", 0)[0]
        elif name in ("ASCII85Decode", "A85"):
            body = data.strip()
            body = body[2:] if body.startswith(b"<~") else body
            body = body.split(b"~>")[0]
            try:
                data = base64.a85decode(re.sub(rb"\s", b"", body))
            except ValueError:
                data = None
        else:                                           # DCT, JPX, CCITT, JBIG2, LZW, RunLength: not text
            return None
        if data is None:
            return None
    return data


def streams(raw: bytes) -> list[tuple[int, int, bytes, bytes]]:
    """(start, end, dictionary, data) for every stream: the body runs from after `stream` to `endstream`."""
    out = []
    for m in _STREAM_RE.finditer(raw):
        start = m.end()
        end = raw.find(b"endstream", start)
        if end < 0:
            continue
        objs = list(_OBJ_RE.finditer(raw, max(0, m.start() - 4096), m.start()))
        dictionary = raw[objs[-1].end():m.start()] if objs else raw[max(0, m.start() - 4096):m.start()]
        body = raw[start:end]
        if body.endswith(b"\r\n"):
            body = body[:-2]
        elif body.endswith((b"\n", b"\r")):
            body = body[:-1]
        out.append((m.start(), end + len(b"endstream"), dictionary, body))
    return out


def read_pdf(raw: bytes) -> PdfReport:
    """Every Secret Key and Setup Code link in a PDF, split by where it sits, plus what may hide one."""
    report = PdfReport()
    found = streams(raw)

    # Outside the streams: the document properties (the Info dictionary), annotations and form fields.
    parts, last = [], 0
    for start, end, _, _ in found:
        parts.append(raw[last:start])
        last = end
    parts.append(raw[last:])
    outside = b" ".join(parts)
    meta_texts = [outside.decode("latin-1"), outside.replace(b"\x00", b"").decode("latin-1"),
                  " ".join(decode_text(s) for s in string_groups(outside))]
    meta_raw = [outside]
    page_texts: list[str] = []

    budget = MAX_INFLATE
    for _, _, dictionary, body in found:
        if _BINARY_STREAM_RE.search(dictionary):
            continue
        data = decode_stream(dictionary, body, budget) if _filters(dictionary) else body
        if data is None:
            if any(f in ("FlateDecode", "Fl", "ASCIIHexDecode", "AHx", "ASCII85Decode", "A85")
                   for f in _filters(dictionary)):
                report.unread_streams += 1
            continue
        budget -= len(data)
        strings = [decode_text(s) for s in string_groups(data)]
        if _META_TYPE_RE.search(dictionary):            # object streams and XMP metadata
            meta_texts += [data.decode("latin-1"), " ".join(strings)]
            meta_raw.append(data)
        else:                                           # page content; a line split over several operators is
            page_texts += [" ".join(strings), data.decode("latin-1")]          # joined within its text object
            for block in _TEXT_OBJECT_RE.findall(data):
                page_texts.append("".join(decode_text(s) for s in string_groups(block)))
        if budget <= 0:
            break

    meta, page = "\n".join(meta_texts), "\n".join(page_texts)
    n_meta, meta_link_keys = setup_links(meta)
    n_page, page_link_keys = setup_links(page)
    report.setup_links = n_meta + n_page
    report.meta_keys = _merge(find_keys(meta), meta_link_keys)
    report.page_keys = _merge(find_keys(page), page_link_keys)

    joined = b" ".join(meta_raw)
    report.encrypted = b"/Encrypt" in outside
    report.typed_notes = len(_FREETEXT_RE.findall(joined)) + len(_TX_VALUE_RE.findall(joined))
    m = _PRODUCER_RE.search(outside)
    if m:
        report.producer = decode_text(_literal(b"(" + m.group(1) + b")", 0)[0])[:80]
    return report


def _merge(a: list[str], b: list[str]) -> list[str]:
    return a + [k for k in b if k not in a]
