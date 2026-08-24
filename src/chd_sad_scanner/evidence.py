"""
Auto-generates "evidence screenshot" PNGs of each finding's matched text,
terminal/grep-output style, with the matched keyword or value highlighted.

This replaces the manual step of taking a screenshot of a terminal window
(what the Sarvatra sample report does by hand) with a reproducible,
scriptable step -- same visual convention, but generated automatically
every run so the report and the underlying evidence never drift apart.

If you additionally want a REAL terminal screenshot (e.g. to show the exact
grep command line you ran), see docs/SETUP_GUIDE.md section "Adding your
own screenshots" -- the report generator will happily embed any .png you
drop into the evidence/ folder alongside the auto-generated ones.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

WIDTH = 1400
PADDING = 24
LINE_HEIGHT = 26
BG = (30, 30, 30)
FG = (220, 220, 220)
HL_BG = (255, 213, 0)
HL_FG = (0, 0, 0)
FONT_SIZE = 16


def _font():
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    ]
    for c in candidates:
        if Path(c).exists():
            try:
                return ImageFont.truetype(c, FONT_SIZE)
            except Exception:
                continue
    return ImageFont.load_default()


def render_evidence_png(
    out_path: str | Path,
    header_line: str,
    body_line: str,
    highlight: str | None = None,
    source_label: str = "",
) -> Path:
    """
    header_line: e.g. 'grep -inE "cardNumber|pan|cvv" strings_extracted.txt'
    body_line:   the actual matched text (already masked/redacted per policy)
    highlight:   substring to highlight in yellow, if present in body_line
    """
    font = _font()
    lines = [f"$ {header_line}", body_line]
    if source_label:
        lines.append(f"# source offset: {source_label}")

    # wrap long body lines
    wrapped: list[str] = []
    for ln in lines:
        while len(ln) > 160:
            wrapped.append(ln[:160])
            ln = "    " + ln[160:]
        wrapped.append(ln)

    height = PADDING * 2 + LINE_HEIGHT * len(wrapped)
    img = Image.new("RGB", (WIDTH, height), BG)
    draw = ImageDraw.Draw(img)

    y = PADDING
    for ln in wrapped:
        if highlight and highlight in ln:
            pre, _, post = ln.partition(highlight)
            x = PADDING
            draw.text((x, y), pre, font=font, fill=FG)
            x += draw.textlength(pre, font=font)
            hw = draw.textlength(highlight, font=font)
            draw.rectangle([x - 2, y - 2, x + hw + 2, y + LINE_HEIGHT - 4], fill=HL_BG)
            draw.text((x, y), highlight, font=font, fill=HL_FG)
            x += hw
            draw.text((x, y), post, font=font, fill=FG)
        else:
            draw.text((PADDING, y), ln, font=font, fill=FG)
        y += LINE_HEIGHT

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path)
    return out_path
