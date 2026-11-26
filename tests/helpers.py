"""Test fixtures built at run time: fake Secret Keys (never stored in the repository) and files laid out the way the
real ones are. kit_pdf() writes a PDF object for object as PDFKit 0.8.3 does for 1Password's web app (checked
against a real pdfkit@0.8.3 run, tools/make_sample.js), with switches for what other programs do to a kit."""
from __future__ import annotations

import io
import random
import zipfile
import zlib
from email.message import EmailMessage
from urllib.parse import quote

from kitscan.keys import SECRET_ALPHABET

ID_ALPHABET = "ABCDEFGHJKLMNPQRSTVWXYZ23456789"


def fake_key(seed: int | None = None, account: str | None = None) -> str:
    rnd = random.Random(seed)
    acct = account or "".join(rnd.choice(ID_ALPHABET) for _ in range(6))
    r = "".join(rnd.choice(SECRET_ALPHABET) for _ in range(26))
    return f"A3-{acct}-{r[:6]}-{r[6:11]}-{r[11:16]}-{r[16:21]}-{r[21:]}"


def setup_link(key: str, email: str = "kit-test@example.com", server: str = "https://example-team.1password.com"):
    return (f"onepassword://team-account/add?email={quote(email, safe='')}&key={quote(key, safe='')}"
            f"&server={quote(server, safe='')}")


def _lit(s: str) -> bytes:
    """A PDF literal string the way PDFKit writes one (UTF-16BE with a byte-order mark for non-ASCII)."""
    if any(ord(c) > 0x7F for c in s):
        b = b"\xfe\xff" + s.encode("utf-16-be")
    else:
        b = s.encode("latin-1")
    b = b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
    return b"(" + b + b")"


def _text_op(font: str, size: int, x: float, y: float, text: str, split: int | None, hexed: bool) -> bytes:
    if hexed:
        pieces = [text] if not split else [text[i:i + split] for i in range(0, len(text), split)]
        arr = b" 0 ".join(b"<" + p.encode("latin-1").hex().encode() + b">" for p in pieces)
        show = b"[" + arr + b" 0] TJ"
    elif split:                                       # one Tj per piece: how some printers write text
        show = b"\n".join(_lit(text[i:i + split]) + b" Tj" for i in range(0, len(text), split))
    else:
        show = _lit(text) + b" Tj"
    return (b"q\n1 0 0 -1 0 792 cm\nBT\n1 0 0 1 %d %.3f Tm\n/%s %d Tf\n" % (x, y, font.encode(), size)
            + show + b"\nET\nQ\n")


def kit_pdf(key: str | None, *, email: str = "kit-test@example.com",
            server: str = "https://example-team.1password.com", info: bool = True, page: bool = True,
            compress: bool = True, hexed: bool = True, split: int | None = None, filters: str = "flate",
            utf16_info: bool = False, info_in_objstm: bool = False, encrypt: bool = False,
            freetext: str | None = None, filled_field: str | None = None, producer: str = "PDFKit",
            extra_page_text: str = "") -> bytes:
    content = b"1 0 0 -1 0 792 cm\n"
    for label, y in (("SIGN-IN ADDRESS", 434.102), ("EMAIL ADDRESS", 368.102), ("SECRET KEY", 301.102),
                     ("PASSWORD", 235.102)):
        content += _text_op("F1", 11, 60, y, label, None, hexed)
    content += _text_op("F1", 14, 62, 405.948, server, None, hexed)
    content += _text_op("F1", 14, 62, 339.948, email, None, hexed)
    if page and key:
        content += _text_op("F2", 14, 62, 269.194, key, split, hexed)
    if extra_page_text:
        content += _text_op("F1", 12, 62, 100, extra_page_text, None, hexed)

    if filters == "flate" and compress:
        body, filt = zlib.compress(content), b"/Filter /FlateDecode"
    elif filters == "ahx+flate":
        body, filt = zlib.compress(content).hex().encode() + b">", b"/Filter [/ASCIIHexDecode /FlateDecode]"
    elif filters == "a85":
        import base64
        body, filt = base64.a85encode(content, adobe=True), b"/Filter /ASCII85Decode"
    else:
        body, filt = content, b""

    info_entries = [b"/Producer " + _lit(producer), b"/Creator " + _lit(producer),
                    b"/CreationDate (D:20261126103956Z)"]
    if info and key:
        link = setup_link(key, email, server)
        # utf16_info: how Acrobat-style writers store document properties, a UTF-16 hex string <FEFF...>
        value = (b"<FEFF" + link.encode("utf-16-be").hex().upper().encode() + b">") if utf16_info else _lit(link)
        info_entries.append(b"/OnePasswordURL " + value)
    info_dict = b"<<\n" + b"\n".join(info_entries) + b"\n>>"

    objs: dict[int, bytes] = {
        5: b"<<\n/Type /Page\n/Parent 1 0 R\n/MediaBox [0 0 612 792]\n/Contents 3 0 R\n/Resources 4 0 R"
           + (b"\n/Annots [9 0 R]" if freetext is not None else b"") + b"\n>>",
        4: b"<<\n/ProcSet [/PDF /Text /ImageB /ImageC /ImageI]\n/Font <<\n/F1 6 0 R\n/F2 7 0 R\n>>\n>>",
        6: b"<<\n/Type /Font\n/BaseFont /Helvetica\n/Subtype /Type1\n/Encoding /WinAnsiEncoding\n>>",
        7: b"<<\n/Type /Font\n/BaseFont /Courier-Bold\n/Subtype /Type1\n/Encoding /WinAnsiEncoding\n>>",
        2: b"<<\n/Type /Catalog\n/Pages 1 0 R" + (b"\n/AcroForm << /Fields [10 0 R] >>" if filled_field else b"")
           + b"\n>>",
        1: b"<<\n/Type /Pages\n/Count 1\n/Kids [5 0 R]\n>>",
        3: b"<<\n/Length %d\n%s\n>>\nstream\n" % (len(body), filt) + body + b"\nendstream",
    }
    if freetext is not None:
        objs[9] = (b"<< /Type /Annot /Subtype /FreeText /Rect [62 230 300 250] /Contents " + _lit(freetext)
                   + b" /DA (/Helv 12 Tf 0 g) >>")
    if filled_field:
        objs[10] = b"<< /FT /Tx /T (password) /V " + _lit(filled_field) + b" /Rect [62 230 300 250] >>"
    if info_in_objstm:                                # how a re-save in a newer PDF writer packs small objects
        head = b"8 0 "
        packed = head + info_dict
        data = zlib.compress(packed)
        objs[11] = (b"<<\n/Type /ObjStm\n/N 1\n/First %d\n/Length %d\n/Filter /FlateDecode\n>>\nstream\n"
                    % (len(head), len(data)) + data + b"\nendstream")
    else:
        objs[8] = info_dict
    if encrypt:
        objs[12] = b"<< /Filter /Standard /V 2 /R 3 /O <00> /U <00> /P -4 >>"

    out = bytearray(b"%PDF-1.3\n%\xff\xff\xff\xff\n")
    offsets = {}
    for num in sorted(objs, key=lambda n: [5, 4, 8, 6, 7, 2, 1, 3, 9, 10, 11, 12].index(n)):
        offsets[num] = len(out)
        out += b"%d 0 obj\n" % num + objs[num] + b"\nendobj\n"
    size = max(objs) + 1
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    for n in range(1, size):
        out += b"%010d 00000 n \n" % offsets.get(n, 0)
    trailer = b"/Size %d\n/Root 2 0 R\n/Info 8 0 R" % size + (b"\n/Encrypt 12 0 R" if encrypt else b"")
    out += b"trailer\n<<\n" + trailer + b"\n>>\nstartxref\n%d\n%%%%EOF\n" % xref
    return bytes(out)


def plain_pdf(text: str = "Quarterly report, nothing secret here") -> bytes:
    return kit_pdf(None, info=False, page=False, extra_page_text=text, producer="LibreOffice")


def docx(runs: list[str]) -> bytes:
    body = "".join(f"<w:r><w:t>{r}</w:t></w:r>" for r in runs)
    xml = ('<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/'
           f'wordprocessingml/2006/main"><w:body><w:p>{body}</w:p></w:body></w:document>')
    return _zip({"[Content_Types].xml": "<Types/>", "word/document.xml": xml})


def xlsx(cells: list[str]) -> bytes:
    sis = "".join(f"<si><t>{c}</t></si>" for c in cells)
    xml = f'<?xml version="1.0"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">{sis}</sst>'
    return _zip({"[Content_Types].xml": "<Types/>", "xl/sharedStrings.xml": xml})


def _zip(members: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


def zip_of(members: dict[str, bytes]) -> bytes:
    return _zip(members)


def eml(attachment: bytes | None = None, name: str = "1Password Emergency Kit.pdf", body: str = "For safekeeping") -> bytes:
    msg = EmailMessage()
    msg["From"] = "me@example.com"
    msg["To"] = "me@example.com"
    msg["Subject"] = "kit"
    msg.set_content(body)
    if attachment is not None:
        msg.add_attachment(attachment, maintype="application", subtype="pdf", filename=name)
    return bytes(msg)
