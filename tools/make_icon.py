r"""Builds the FileGuard application icon from the source emblem PNG.

Usage (from the repository root):
    python tools\make_icon.py

Inputs:
    "Центральная эмблема FileGuard на прозрачном фоне.png" in the repository root
Outputs:
    crates/fileguard-gui/assets/fileguard.ico   (16..256 px, uncompressed BMP frames)
    crates/fileguard-gui/assets/icon_64.rgba    (64x64 straight RGBA for egui)
    crates/fileguard-gui/assets/icon_256.rgba   (256x256 straight RGBA for the window icon)

The emblem is centred on a square transparent canvas with a small margin so
that small 16/24/32 px icon sizes stay recognisable on the taskbar and in the
notification area.
"""
from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "Центральная эмблема FileGuard на прозрачном фоне.png"
ICO_OUT = ROOT / "crates" / "fileguard-gui" / "assets" / "fileguard.ico"
RGBA_OUT = ROOT / "crates" / "fileguard-gui" / "assets" / "icon_64.rgba"
RGBA_256_OUT = ROOT / "crates" / "fileguard-gui" / "assets" / "icon_256.rgba"
SIZES = [16, 20, 24, 32, 40, 48, 64, 128, 256]
MARGIN = 0.05  # fraction of the square side kept transparent around the emblem


def square_logo(src: Path) -> Image.Image:
    img = Image.open(src).convert("RGBA")
    alpha = img.getchannel("A")
    bbox = alpha.getbbox()
    if bbox is None:
        raise SystemExit(f"Source image has no visible pixels: {src}")
    emblem = img.crop(bbox)
    side = int(round(max(emblem.width, emblem.height) * (1.0 + 2.0 * MARGIN)))
    canvas = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    canvas.paste(emblem, ((side - emblem.width) // 2, (side - emblem.height) // 2), emblem)
    return canvas


def main() -> int:
    if not SRC.exists():
        print(f"Source logo not found: {SRC}", file=sys.stderr)
        return 1
    logo = square_logo(SRC)
    # Resize progressively so that 16/20/24 px frames stay crisp enough.
    ICO_OUT.parent.mkdir(parents=True, exist_ok=True)
    logo.resize((256, 256), Image.Resampling.LANCZOS).save(
        ICO_OUT,
        format="ICO",
        sizes=[(s, s) for s in SIZES],
        bitmap_format="bmp",
    )
    RGBA_OUT.write_bytes(logo.resize((64, 64), Image.Resampling.LANCZOS).tobytes())
    RGBA_256_OUT.write_bytes(logo.resize((256, 256), Image.Resampling.LANCZOS).tobytes())
    print(f"Icon written: {ICO_OUT} ({ICO_OUT.stat().st_size} bytes, sizes {SIZES})")
    print(f"RGBA written: {RGBA_OUT} ({RGBA_OUT.stat().st_size} bytes)")
    print(f"RGBA written: {RGBA_256_OUT} ({RGBA_256_OUT.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
