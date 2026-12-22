"""
Generates bespoke 2x supersampled Obsidian Sovereign Vault artwork for ShieldVault BNB.
Outputs:
  - public/vault-logo.png (512x512)
  - public/vault-hero.png (1280x520)
"""

import math
from pathlib import Path
import numpy as np
from PIL import Image, ImageDraw, ImageFilter

OUT_DIR = Path(__file__).resolve().parent.parent / "public"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def make_logo():
    w, h = 1024, 1024  # 2x supersample -> 512x512
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    cx, cy = w / 2.0, h / 2.0
    dist = np.sqrt((xx - cx) ** 2 + (yy - cy) ** 2) / (w * 0.5)

    bg = np.zeros((h, w, 4), dtype=np.uint8)
    # Obsidian radial vignette with warm gold core glow
    glow = np.clip(1.0 - dist * 1.15, 0.0, 1.0) ** 2.2
    bg[..., 0] = np.clip(8 + glow * 44, 0, 255).astype(np.uint8)
    bg[..., 1] = np.clip(10 + glow * 34, 0, 255).astype(np.uint8)
    bg[..., 2] = np.clip(15 + glow * 14, 0, 255).astype(np.uint8)
    bg[..., 3] = 255

    img = Image.fromarray(bg, "RGBA")
    draw = ImageDraw.Draw(img, "RGBA")

    # Outer precision ring
    draw.ellipse([96, 96, w - 96, h - 96], outline=(240, 185, 11, 70), width=4)
    draw.ellipse([132, 132, w - 132, h - 132], outline=(240, 185, 11, 35), width=2)

    # Shield polygon
    shield_outer = [
        (512, 178),
        (792, 294),
        (768, 594),
        (512, 846),
        (256, 594),
        (232, 294),
    ]
    shield_inner = [
        (512, 224),
        (742, 322),
        (722, 578),
        (512, 790),
        (302, 578),
        (282, 322),
    ]
    draw.polygon(shield_outer, fill=(17, 21, 29, 245), outline=(240, 185, 11, 235))
    # Thicker gold rim
    draw.line(shield_outer + [shield_outer[0]], fill=(240, 185, 11, 255), width=14, joint="curve")
    draw.line(shield_inner + [shield_inner[0]], fill=(16, 185, 129, 115), width=4, joint="curve")

    # Merkle tree diamonds inside shield
    top = (512, 336)
    mid_l = (394, 488)
    mid_r = (630, 488)
    bot_c = (512, 650)

    for p1, p2 in [(top, mid_l), (top, mid_r), (mid_l, bot_c), (mid_r, bot_c), (mid_l, mid_r)]:
        draw.line([p1, p2], fill=(240, 185, 11, 175), width=7)

    for (px, py), r, col in [
        (top, 30, (240, 185, 11, 255)),
        (mid_l, 22, (16, 185, 129, 255)),
        (mid_r, 22, (16, 185, 129, 255)),
        (bot_c, 28, (240, 185, 11, 255)),
    ]:
        draw.ellipse([px - r - 12, py - r - 12, px + r + 12, py + r + 12], fill=(col[0], col[1], col[2], 38))
        draw.polygon(
            [(px, py - r), (px + r, py), (px, py + r), (px - r, py)],
            fill=(11, 14, 20, 255),
            outline=col,
        )
        draw.line(
            [(px, py - r), (px + r, py), (px, py + r), (px - r, py), (px, py - r)],
            fill=col,
            width=6,
        )

    final = img.resize((512, 512), Image.Resampling.LANCZOS)
    final.save(OUT_DIR / "vault-logo.png")
    print(f"SAVED {OUT_DIR / 'vault-logo.png'}")


def make_hero():
    w, h = 2560, 1040  # 2x supersample -> 1280x520
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)

    # Rich obsidian base gradient
    grad_x = xx / w
    grad_y = yy / h
    r = 7 + 16 * (1 - grad_y) + 22 * np.exp(-((grad_x - 0.78) ** 2 / 0.06 + (grad_y - 0.45) ** 2 / 0.22))
    g = 9 + 14 * (1 - grad_y) + 18 * np.exp(-((grad_x - 0.78) ** 2 / 0.06 + (grad_y - 0.45) ** 2 / 0.22)) + 16 * np.exp(-((grad_x - 0.25) ** 2 / 0.14 + (grad_y - 0.85) ** 2 / 0.2))
    b = 14 + 20 * (1 - grad_y) + 6 * np.exp(-((grad_x - 0.78) ** 2 / 0.06 + (grad_y - 0.45) ** 2 / 0.22)) + 18 * np.exp(-((grad_x - 0.25) ** 2 / 0.14 + (grad_y - 0.85) ** 2 / 0.2))

    arr = np.stack(
        [
            np.clip(r, 0, 255).astype(np.uint8),
            np.clip(g, 0, 255).astype(np.uint8),
            np.clip(b, 0, 255).astype(np.uint8),
            np.full((h, w), 255, dtype=np.uint8),
        ],
        axis=-1,
    )
    img = Image.fromarray(arr, "RGBA")
    overlay = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay, "RGBA")

    # Subtle cryptographic grid
    for x in range(0, w, 96):
        draw.line([(x, 0), (x, h)], fill=(255, 255, 255, 10), width=2)
    for y in range(0, h, 96):
        draw.line([(0, y), (w, y)], fill=(255, 255, 255, 10), width=2)

    # Privacy-Pool Merkle Lattice on right half
    nodes = [
        (1940, 200, 18, (240, 185, 11, 255)),  # Root
        (1710, 420, 13, (240, 185, 11, 220)),
        (2170, 420, 13, (240, 185, 11, 220)),
        (1580, 660, 11, (16, 185, 129, 230)),
        (1840, 660, 11, (16, 185, 129, 230)),
        (2040, 660, 11, (16, 185, 129, 230)),
        (2300, 660, 11, (16, 185, 129, 230)),
        (1510, 860, 8, (148, 163, 184, 175)),
        (1650, 860, 8, (148, 163, 184, 175)),
        (1770, 860, 8, (148, 163, 184, 175)),
        (1910, 860, 8, (148, 163, 184, 175)),
        (1970, 860, 8, (148, 163, 184, 175)),
        (2110, 860, 8, (148, 163, 184, 175)),
        (2230, 860, 8, (148, 163, 184, 175)),
        (2370, 860, 8, (148, 163, 184, 175)),
    ]
    edges = [
        (0, 1), (0, 2),
        (1, 3), (1, 4), (2, 5), (2, 6),
        (3, 7), (3, 8), (4, 9), (4, 10),
        (5, 11), (5, 12), (6, 13), (6, 14),
    ]
    for i, j in edges:
        x1, y1 = nodes[i][0], nodes[i][1]
        x2, y2 = nodes[j][0], nodes[j][1]
        draw.line([(x1, y1), (x2, y2)], fill=(240, 185, 11, 78 if i < 3 else 52), width=4)

    # Concentric aura arcs around Merkle root
    rx, ry = nodes[0][0], nodes[0][1]
    for rad, alpha in [(180, 48), (340, 28), (520, 18)]:
        draw.ellipse([rx - rad, ry - rad, rx + rad, ry + rad], outline=(240, 185, 11, alpha), width=3)

    # Glow pass
    glow_layer = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow_layer, "RGBA")
    for x, y, rad, col in nodes:
        gdraw.ellipse([x - rad * 3, y - rad * 3, x + rad * 3, y + rad * 3], fill=(col[0], col[1], col[2], 70))
    glow_layer = glow_layer.filter(ImageFilter.GaussianBlur(radius=18))
    img = Image.alpha_composite(img, glow_layer)
    img = Image.alpha_composite(img, overlay)

    ndraw = ImageDraw.Draw(img, "RGBA")
    for x, y, rad, col in nodes:
        ndraw.ellipse([x - rad, y - rad, x + rad, y + rad], fill=(10, 13, 19, 255), outline=col, width=5)

    # Ambient golden particles along sine curve on left/center-bottom
    for k in range(34):
        t = k / 33.0
        px = int(80 + t * 1450)
        py = int(820 - math.sin(t * math.pi * 2.2) * 90 + (k % 3 - 1) * 38)
        rr = 3 + (k % 3)
        ndraw.ellipse([px - rr, py - rr, px + rr, py + rr], fill=(240, 185, 11, 55 + (k % 4) * 20))

    final = img.resize((1280, 520), Image.Resampling.LANCZOS)
    final.save(OUT_DIR / "vault-hero.png")
    print(f"SAVED {OUT_DIR / 'vault-hero.png'}")


if __name__ == "__main__":
    make_logo()
    make_hero()
