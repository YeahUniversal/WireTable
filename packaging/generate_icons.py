#!/usr/bin/env python3
"""Generates or stages crisp RGBA PNG & SVG icons for WireTable.

Usage:
  # Stage prebuilt icons into <out_dir> (used by scripts/package.sh; stdlib-only for CI):
  python3 packaging/generate_icons.py <out_dir>

  # Regenerate canonical packaging/wiretable-logo.png, packaging/icons/*.png,
  # and packaging/wiretable.svg from a source logo image (requires Pillow):
  python3 packaging/generate_icons.py --source /path/to/WireTable.png --regenerate
"""

import argparse
import base64
import os
import shutil
import sys
from collections import deque

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ICONS_DIR = os.path.join(SCRIPT_DIR, "icons")
MASTER_LOGO = os.path.join(SCRIPT_DIR, "wiretable-logo.png")
SVG_PATH = os.path.join(SCRIPT_DIR, "wiretable.svg")
SIZES = (64, 128, 256, 512)


def extract_transparent_logo(source_path: str):
    """Remove exterior pure-black background while preserving internal dark details (e.g. eye)."""
    from PIL import Image

    src = Image.open(source_path).convert("RGBA")
    w, h = src.size
    px = src.load()

    # If the source already has meaningful transparency, skip background flood-fill
    alpha_extrema = src.getchannel("A").getextrema()
    if alpha_extrema[0] == 255:
        visited = [[False] * w for _ in range(h)]
        bg_mask = [[False] * w for _ in range(h)]

        def is_dark(r: int, g: int, b: int) -> bool:
            return max(r, g, b) <= 18

        for y in range(h):
            for x in range(w):
                if not visited[y][x] and is_dark(*px[x, y][:3]):
                    comp = []
                    touches_border = False
                    q = deque([(x, y)])
                    visited[y][x] = True
                    while q:
                        cx, cy = q.popleft()
                        comp.append((cx, cy))
                        if cx == 0 or cy == 0 or cx == w - 1 or cy == h - 1:
                            touches_border = True
                        for nx, ny in ((cx + 1, cy), (cx - 1, cy), (cx, cy + 1), (cx, cy - 1)):
                            if (
                                0 <= nx < w
                                and 0 <= ny < h
                                and not visited[ny][nx]
                                and is_dark(*px[nx, ny][:3])
                            ):
                                visited[ny][nx] = True
                                q.append((nx, ny))
                    if touches_border or len(comp) > 1800:
                        for cx, cy in comp:
                            bg_mask[cy][cx] = True

        for y in range(h):
            for x in range(w):
                if bg_mask[y][x]:
                    px[x, y] = (0, 0, 0, 0)

    bbox = src.getbbox()
    if bbox:
        cropped = src.crop(bbox)
    else:
        cropped = src

    cw, ch = cropped.size
    side = int(max(cw, ch) * 1.12)
    logo_sq = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    logo_sq.paste(cropped, ((side - cw) // 2, (side - ch) // 2), cropped)
    return logo_sq


def render_app_icon(logo_sq, size: int):
    """Render WireTable obsidian rounded-square desktop/AppImage icon at `size`x`size`."""
    from PIL import Image, ImageDraw

    s2 = size * 2
    img = Image.new("RGBA", (s2, s2), (0, 0, 0, 0))

    bg = Image.new("RGBA", (s2, s2), (0, 0, 0, 255))
    bpx = bg.load()
    for y in range(s2):
        t = y / max(s2 - 1, 1)
        r = int(10 + t * 9)
        g = int(14 + t * 12)
        b = int(23 + t * 20)
        for x in range(s2):
            bpx[x, y] = (r, g, b, 255)

    pad = int(s2 * 0.04)
    radius = int(s2 * 0.22)
    mask = Image.new("L", (s2, s2), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [pad, pad, s2 - 1 - pad, s2 - 1 - pad], radius=radius, fill=255
    )
    img.paste(bg, (0, 0), mask)

    border_layer = Image.new("RGBA", (s2, s2), (0, 0, 0, 0))
    ImageDraw.Draw(border_layer).rounded_rectangle(
        [pad + 2, pad + 2, s2 - 3 - pad, s2 - 3 - pad],
        radius=max(1, radius - 2),
        outline=(56, 72, 108, 160),
        width=max(2, s2 // 128),
    )
    img = Image.alpha_composite(img, border_layer)

    inner_size = int(s2 * 0.80)
    dragon = logo_sq.resize((inner_size, inner_size), Image.Resampling.LANCZOS)
    offset = (s2 - inner_size) // 2
    img.paste(dragon, (offset, offset), dragon)

    return img.resize((size, size), Image.Resampling.LANCZOS)


def regenerate_assets(source_path: str) -> None:
    from PIL import Image

    os.makedirs(ICONS_DIR, exist_ok=True)
    logo_sq = extract_transparent_logo(source_path)

    logo_sq.resize((512, 512), Image.Resampling.LANCZOS).save(MASTER_LOGO, optimize=True)
    logo_sq.resize((128, 128), Image.Resampling.LANCZOS).save(
        os.path.join(ICONS_DIR, "wiretable-logo-128.png"), optimize=True
    )

    for sz in SIZES:
        out_path = os.path.join(ICONS_DIR, f"wiretable-{sz}.png")
        render_app_icon(logo_sq, sz).save(out_path, optimize=True)

    # Update scalable SVG wrapper embedding the 512x512 crisp icon
    with open(os.path.join(ICONS_DIR, "wiretable-512.png"), "rb") as f:
        b64 = base64.b64encode(f.read()).decode("ascii")
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512">\n'
        f'  <image width="512" height="512" href="data:image/png;base64,{b64}"/>\n'
        "</svg>\n"
    )
    with open(SVG_PATH, "w", encoding="utf-8") as f:
        f.write(svg)


def stage_icons(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    for sz in SIZES:
        src = os.path.join(ICONS_DIR, f"wiretable-{sz}.png")
        dst = os.path.join(out_dir, f"wiretable-{sz}.png")
        if not os.path.isfile(src):
            raise FileNotFoundError(
                f"Missing prebuilt icon {src}. Run with --regenerate to build icons."
            )
        shutil.copy2(src, dst)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate or stage WireTable icons.")
    parser.add_argument("out_dir", nargs="?", default=None, help="Output directory to stage icons into.")
    parser.add_argument("--source", default=MASTER_LOGO, help="Source logo image path for regeneration.")
    parser.add_argument("--regenerate", action="store_true", help="Regenerate committed icons from source.")
    args = parser.parse_args()

    if args.regenerate:
        regenerate_assets(args.source)
        print(f"Regenerated icons in {ICONS_DIR} and {SVG_PATH}")

    if args.out_dir:
        stage_icons(args.out_dir)


if __name__ == "__main__":
    main()
