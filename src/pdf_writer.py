"""Zero-dependency pure-Python PDF 1.4 report writer for investigation reports."""

import textwrap
from typing import List, Tuple


PAGE_WIDTH = 612   # US Letter width in points (8.5 in)
PAGE_HEIGHT = 792  # US Letter height in points (11 in)
MARGIN_X = 48
MARGIN_TOP = 54
MARGIN_BOTTOM = 50
CONTENT_WIDTH = PAGE_WIDTH - (2 * MARGIN_X)


def _pdf_escape(text: str) -> str:
    """Escape PDF string literals and coerce characters safely to Latin-1/ASCII."""
    safe = (text or "").encode("latin-1", errors="replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class SimplePDFWriter:
    """Build clean multi-page PDF documents with headings, wrapped text, and key-value rows."""

    def __init__(self, title: str, subtitle: str = "") -> None:
        self.title = title
        self.subtitle = subtitle
        self.pages: List[List[str]] = []
        self.y = PAGE_HEIGHT - MARGIN_TOP
        self._new_page(initial=True)

    def _new_page(self, initial: bool = False) -> None:
        self.pages.append([])
        self.y = PAGE_HEIGHT - MARGIN_TOP
        if initial:
            # Top banner bar
            self._rect(0, PAGE_HEIGHT - 74, PAGE_WIDTH, 74, fill_rgb=(0.067, 0.11, 0.18))
            self._text(MARGIN_X, PAGE_HEIGHT - 34, self.title, size=16, bold=True, rgb=(1.0, 1.0, 1.0))
            if self.subtitle:
                self._text(MARGIN_X, PAGE_HEIGHT - 54, self.subtitle, size=9, bold=False, rgb=(0.75, 0.82, 0.92))
            self.y = PAGE_HEIGHT - 96

    def _ensure_space(self, needed_height: float) -> None:
        if self.y - needed_height < MARGIN_BOTTOM:
            self._new_page(initial=False)

    def _rect(self, x: float, y: float, w: float, h: float, fill_rgb: Tuple[float, float, float]) -> None:
        r, g, b = fill_rgb
        cmd = f"q {r:.3f} {g:.3f} {b:.3f} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f Q"
        self.pages[-1].append(cmd)

    def _line(self, x1: float, y1: float, x2: float, y2: float, rgb: Tuple[float, float, float] = (0.82, 0.85, 0.90)) -> None:
        r, g, b = rgb
        cmd = f"q {r:.3f} {g:.3f} {b:.3f} RG 0.7 w {x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S Q"
        self.pages[-1].append(cmd)

    def _text(
        self,
        x: float,
        y: float,
        text: str,
        size: int = 10,
        bold: bool = False,
        mono: bool = False,
        rgb: Tuple[float, float, float] = (0.12, 0.15, 0.20),
    ) -> None:
        font = "/F3" if mono else ("/F2" if bold else "/F1")
        r, g, b = rgb
        escaped = _pdf_escape(text)
        cmd = f"BT {font} {size} Tf {r:.3f} {g:.3f} {b:.3f} rg 1 0 0 1 {x:.1f} {y:.1f} Tm ({escaped}) Tj ET"
        self.pages[-1].append(cmd)

    def add_heading(self, heading: str) -> None:
        self._ensure_space(32)
        self.y -= 8
        self._text(MARGIN_X, self.y, heading, size=12, bold=True, rgb=(0.08, 0.22, 0.42))
        self.y -= 5
        self._line(MARGIN_X, self.y, PAGE_WIDTH - MARGIN_X, self.y, rgb=(0.20, 0.42, 0.68))
        self.y -= 14

    def add_paragraph(self, text: str, size: int = 9, indent: float = 0, mono: bool = False) -> None:
        max_chars = int((CONTENT_WIDTH - indent) / (size * (0.60 if mono else 0.50)))
        max_chars = max(30, max_chars)
        wrapped = textwrap.wrap(text or "", width=max_chars) or [""]
        line_height = size + 4
        for line in wrapped:
            self._ensure_space(line_height + 2)
            self._text(MARGIN_X + indent, self.y, line, size=size, mono=mono)
            self.y -= line_height
        self.y -= 3

    def add_key_value(self, key: str, value: str, mono_value: bool = False) -> None:
        text = f"{key}: {value}"
        max_chars = 88 if mono_value else 96
        wrapped = textwrap.wrap(text, width=max_chars) or [text]
        for idx, line in enumerate(wrapped):
            self._ensure_space(14)
            if idx == 0 and ":" in line:
                k_part, v_part = line.split(":", 1)
                self._text(MARGIN_X, self.y, k_part + ":", size=9, bold=True)
                self._text(MARGIN_X + min(145, (len(k_part) + 2) * 5.2), self.y, v_part.strip(), size=9, mono=mono_value)
            else:
                self._text(MARGIN_X + 12, self.y, line, size=9, mono=mono_value)
            self.y -= 13

    def add_bullet(self, text: str) -> None:
        max_chars = 90
        wrapped = textwrap.wrap(text or "", width=max_chars) or [""]
        for idx, line in enumerate(wrapped):
            self._ensure_space(13)
            prefix = "- " if idx == 0 else "  "
            self._text(MARGIN_X + 8, self.y, prefix + line, size=9)
            self.y -= 13
        self.y -= 1

    def add_spacer(self, points: float = 6) -> None:
        self.y -= points

    def build(self) -> bytes:
        """Assemble PDF 1.4 byte payload."""
        total_pages = len(self.pages)
        # Add page footers
        for page_num, cmds in enumerate(self.pages, start=1):
            footer = f"SSH Incident Investigator | Page {page_num} of {total_pages}"
            cmds.append(
                f"BT /F1 8 Tf 0.45 0.50 0.58 rg 1 0 0 1 {MARGIN_X:.1f} 26.0 Tm ({_pdf_escape(footer)}) ET"
            )

        objects: List[bytes] = []

        def add_obj(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        # Reserve 1: Catalog, 2: Pages, 3-5: Standard Type1 fonts
        add_obj(b"")  # 1 placeholder
        add_obj(b"")  # 2 placeholder
        f1 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        f2 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
        f3 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

        page_obj_ids: List[int] = []
        for cmds in self.pages:
            stream_data = "\n".join(cmds).encode("latin-1", errors="replace")
            content_id = add_obj(
                f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
                + stream_data
                + b"\nendstream"
            )
            page_id = add_obj(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] "
                f"/Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R /F3 {f3} 0 R >> >> "
                f"/Contents {content_id} 0 R >>".encode("ascii")
            )
            page_obj_ids.append(page_id)

        kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
        objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objects[1] = f"<< /Type /Pages /Kids [ {kids_str} ] /Count {len(page_obj_ids)} >>".encode("ascii")

        # Write PDF with exact byte offsets in xref
        chunks: List[bytes] = [b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"]
        offsets: List[int] = [0]
        cursor = len(chunks[0])

        for idx, obj_body in enumerate(objects, start=1):
            offsets.append(cursor)
            entry = f"{idx} 0 obj\n".encode("ascii") + obj_body + b"\nendobj\n"
            chunks.append(entry)
            cursor += len(entry)

        xref_offset = cursor
        xref_lines = [f"xref\n0 {len(objects) + 1}\n", "0000000000 65535 f \n"]
        for off in offsets[1:]:
            xref_lines.append(f"{off:010d} 00000 n \n")
        trailer = (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        )
        chunks.append("".join(xref_lines).encode("ascii") + trailer.encode("ascii"))
        return b"".join(chunks)
