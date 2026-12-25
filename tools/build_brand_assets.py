"""Generate every shipped CyberShield mark from the canonical SVG master."""

from __future__ import annotations

import argparse
import copy
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import cast

from PySide6.QtCore import QBuffer, QIODevice, QRectF, Qt
from PySide6.QtGui import QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

ROOT = Path(__file__).resolve().parents[1]
MASTER = ROOT / "assets/branding/cybershield-icon.svg"
ICON_DIR = ROOT / "assets/branding/icons"
LOGO_DIR = ROOT / "assets/branding/logo"
SIZES = (16, 24, 32, 48, 64, 128, 256, 512)
EXTENSION_SIZES = (16, 32, 48, 128)
SVG_NS = "http://www.w3.org/2000/svg"
ET.register_namespace("", SVG_NS)


def svg_png(size: int) -> bytes:
    renderer = QSvgRenderer(str(MASTER))
    if not renderer.isValid():
        raise ValueError(f"Invalid SVG master: {MASTER}")
    image = QImage(size, size, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    renderer.render(painter, QRectF(0, 0, size, size))
    painter.end()
    buffer = QBuffer()
    if not buffer.open(QIODevice.OpenModeFlag.WriteOnly):
        raise OSError("Could not open PNG output buffer")
    if not image.save(buffer, "PNG"):  # type: ignore[call-overload]
        raise OSError(f"Could not render {size}x{size} PNG")
    result = cast(bytes, buffer.data())
    buffer.close()
    return result


def ico_bytes(frames: list[tuple[int, bytes]]) -> bytes:
    header_size = 6 + 16 * len(frames)
    offset = header_size
    entries = []
    payload = []
    for size, data in frames:
        dimension = 0 if size == 256 else size
        entries.append(
            struct.pack(
                "<BBBBHHII", dimension, dimension, 0, 0, 1, 32, len(data), offset
            )
        )
        payload.append(data)
        offset += len(data)
    return struct.pack("<HHH", 0, 1, len(frames)) + b"".join(entries + payload)


def logo_svg(
    mark: ET.Element, defs: ET.Element, *, vertical: bool, light: bool
) -> bytes:
    shape = copy.deepcopy(mark)
    defs_text = ET.tostring(defs, encoding="unicode")
    mark_text = ET.tostring(shape, encoding="unicode")
    color = "#14283b" if light else "#f2f7fc"
    if vertical:
        view_box, group, text = (
            "0 0 512 640",
            '<g transform="translate(32 16) scale(0.875)">',
            '<text x="256" y="586" text-anchor="middle">CyberShield</text>',
        )
    else:
        view_box, group, text = (
            "0 0 720 160",
            '<g transform="translate(8 8) scale(0.28125)">',
            '<text x="174" y="104">CyberShield</text>',
        )
    svg = (
        f'<svg xmlns="{SVG_NS}" viewBox="{view_box}" role="img" '
        'aria-labelledby="title"><title id="title">CyberShield</title>'
        f"{defs_text}{group}{mark_text}</g>"
        f'<text fill="{color}" font-family="Manrope, Inter, Segoe UI, sans-serif" '
        f'font-size="{72 if vertical else 58}" font-weight="700" letter-spacing="-2">'
        f"{text[text.index('>') + 1 : text.rindex('<')]}</text></svg>"
    )
    return svg.encode("utf-8")


def monochrome_svg(mark: ET.Element, defs: ET.Element, *, color: str) -> bytes:
    shape = copy.deepcopy(mark)
    for element in shape.iter():
        item_id = element.attrib.get("id")
        if item_id == "icon-bg":
            element.set("fill", "none")
            element.set("stroke", "none")
        elif item_id == "shield":
            element.set("fill", "none")
            element.set("stroke", color)
        elif item_id == "core":
            element.set("stroke", color)
        elif item_id == "scan-dot":
            element.set("fill", color)
    defs_copy = copy.deepcopy(defs)
    for gradient in list(defs_copy):
        defs_copy.remove(gradient)
    svg = (
        f'<svg xmlns="{SVG_NS}" viewBox="0 0 512 512" role="img" '
        'aria-labelledby="title"><title id="title">CyberShield monochrome mark</title>'
        f"{ET.tostring(defs_copy, encoding='unicode')}"
        f'<g stroke-linecap="round" stroke-linejoin="round">'
        f"{ET.tostring(shape, encoding='unicode')}</g></svg>"
    )
    return svg.encode("utf-8")


def generated_files() -> dict[Path, bytes]:
    tree = ET.parse(MASTER)
    root = tree.getroot()
    defs = root.find(f"{{{SVG_NS}}}defs")
    mark = root.find(f"{{{SVG_NS}}}g[@id='mark']")
    if defs is None or mark is None:
        raise ValueError("SVG master must define gradients and the #mark group")
    result = {ROOT / "docs/icon.svg": MASTER.read_bytes()}
    pngs = {size: svg_png(size) for size in SIZES}
    result.update(
        {ICON_DIR / f"cybershield-{size}.png": data for size, data in pngs.items()}
    )
    result[ICON_DIR / "cybershield.ico"] = ico_bytes(
        [(size, pngs[size]) for size in (16, 32, 48, 64, 128, 256)]
    )
    for size in EXTENSION_SIZES:
        result[ROOT / f"extension/shield{size}.png"] = pngs[size]
    result[LOGO_DIR / "cybershield-horizontal-dark.svg"] = logo_svg(
        mark, defs, vertical=False, light=False
    )
    result[LOGO_DIR / "cybershield-horizontal-light.svg"] = logo_svg(
        mark, defs, vertical=False, light=True
    )
    result[LOGO_DIR / "cybershield-vertical-dark.svg"] = logo_svg(
        mark, defs, vertical=True, light=False
    )
    result[LOGO_DIR / "cybershield-vertical-light.svg"] = logo_svg(
        mark, defs, vertical=True, light=True
    )
    result[LOGO_DIR / "cybershield-symbol-monochrome-light.svg"] = monochrome_svg(
        mark, defs, color="#f2f7fc"
    )
    result[LOGO_DIR / "cybershield-symbol-monochrome-dark.svg"] = monochrome_svg(
        mark, defs, color="#14283b"
    )
    return result


def build(*, check: bool = False) -> list[Path]:
    changed = []
    for path, data in generated_files().items():
        if check:
            if not path.is_file() or path.read_bytes() != data:
                changed.append(path)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    changed = build(check=args.check)
    if changed:
        print(
            "Generated branding assets are stale:",
            *(str(path) for path in changed),
            sep="\n",
        )
        return 1
    if not args.check:
        print("Generated icon sizes:", ", ".join(str(size) for size in SIZES))
        print(
            "Generated extension variants, site favicon, logos and multi-resolution ICO"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
