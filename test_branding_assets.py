import struct
from pathlib import Path

from PySide6.QtGui import QImage
from PySide6.QtSvg import QSvgRenderer

from tools.build_brand_assets import (
    EXTENSION_SIZES,
    ICON_DIR,
    LOGO_DIR,
    MASTER,
    SIZES,
    generated_files,
)


def test_generated_icon_sizes_and_windows_container_match_the_master():
    assert QSvgRenderer(str(MASTER)).isValid()
    generated = generated_files()
    for size in SIZES:
        image = QImage(str(ICON_DIR / f"cybershield-{size}.png"))
        assert not image.isNull()
        assert image.size().width() == image.size().height() == size
    for size in EXTENSION_SIZES:
        assert (Path(__file__).parent / f"extension/shield{size}.png").read_bytes() == (
            ICON_DIR / f"cybershield-{size}.png"
        ).read_bytes()
    ico = (ICON_DIR / "cybershield.ico").read_bytes()
    reserved, image_type, count = struct.unpack_from("<HHH", ico)
    assert (reserved, image_type, count) == (0, 1, 6)
    assert generated[Path(__file__).parent / "docs/icon.svg"] == MASTER.read_bytes()


def test_generated_logo_variants_are_valid_svg():
    for logo in LOGO_DIR.glob("*.svg"):
        assert QSvgRenderer(str(logo)).isValid(), logo.name
