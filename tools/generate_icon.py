#!/usr/bin/env python3
"""
Generate the custom multi-resolution Windows 10 icon for SmtpTlsAnalyzer.

Design style: Classic Windows system utility
- Crisp blue-to-white gradient mail envelope with navy outline and subtle drop shadow
- Metallic golden padlock on the lower-left/center representing TLS encryption
- Translucent magnifying glass on the lower-right representing diagnostics & analysis

Outputs:
- src/SmtpTlsAnalyzer.App/Assets/app.ico (16, 24, 32, 48, 64, 128, 256 px)
- docs/app-icon-preview.png (256x256 PNG preview)
"""

from __future__ import annotations

import math
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter


def lerp_color(c1: tuple[int, int, int, int], c2: tuple[int, int, int, int], t: float) -> tuple[int, int, int, int]:
    t = max(0.0, min(1.0, t))
    return (
        int(round(c1[0] + (c2[0] - c1[0]) * t)),
        int(round(c1[1] + (c2[1] - c1[1]) * t)),
        int(round(c1[2] + (c2[2] - c1[2]) * t)),
        int(round(c1[3] + (c2[3] - c1[3]) * t)),
    )


def create_vertical_gradient(size: tuple[int, int], top: tuple[int, int, int, int], bottom: tuple[int, int, int, int]) -> Image.Image:
    w, h = size
    img = Image.new("RGBA", (w, h))
    px = img.load()
    for y in range(h):
        color = lerp_color(top, bottom, y / max(1, h - 1))
        for x in range(w):
            px[x, y] = color
    return img


def create_diagonal_gradient(size: tuple[int, int], c1: tuple[int, int, int, int], c2: tuple[int, int, int, int], c3: tuple[int, int, int, int] | None = None) -> Image.Image:
    w, h = size
    img = Image.new("RGBA", (w, h))
    px = img.load()
    denom = max(1, (w - 1) + (h - 1))
    for y in range(h):
        for x in range(w):
            t = (x + y) / denom
            if c3 is None:
                px[x, y] = lerp_color(c1, c2, t)
            elif t < 0.5:
                px[x, y] = lerp_color(c1, c2, t * 2.0)
            else:
                px[x, y] = lerp_color(c2, c3, (t - 0.5) * 2.0)
    return img


def draw_icon(canvas_size: int = 1024) -> Image.Image:
    S = canvas_size
    base = Image.new("RGBA", (S, S), (0, 0, 0, 0))

    # --- 1. Envelope Drop Shadow ---
    env_x0, env_y0, env_x1, env_y1 = 80, 148, 860, 686
    env_radius = 48

    shadow_layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    sdraw = ImageDraw.Draw(shadow_layer)
    sdraw.rounded_rectangle(
        [env_x0 + 10, env_y0 + 26, env_x1 + 10, env_y1 + 26],
        radius=env_radius,
        fill=(12, 34, 68, 95),
    )
    shadow_layer = shadow_layer.filter(ImageFilter.GaussianBlur(radius=24))
    base.alpha_composite(shadow_layer)

    # --- 2. Envelope Body (blue-to-white classic Windows gradient) ---
    env_w = env_x1 - env_x0
    env_h = env_y1 - env_y0
    body_mask = Image.new("L", (env_w, env_h), 0)
    ImageDraw.Draw(body_mask).rounded_rectangle([0, 0, env_w - 1, env_h - 1], radius=env_radius, fill=255)

    body_grad = create_vertical_gradient(
        (env_w, env_h),
        top=(234, 244, 255, 255),     # #EAF4FF soft sky white
        bottom=(176, 212, 248, 255),  # #B0D4F8 crisp classic Windows blue
    )
    # Glossy white highlight across top half
    gloss = Image.new("RGBA", (env_w, env_h), (0, 0, 0, 0))
    ImageDraw.Draw(gloss).polygon(
        [(0, 0), (env_w, 0), (env_w, int(env_h * 0.44)), (0, int(env_h * 0.60))],
        fill=(255, 255, 255, 70),
    )
    body_grad.alpha_composite(gloss)

    env_layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    env_layer.paste(body_grad, (env_x0, env_y0), body_mask)

    edraw = ImageDraw.Draw(env_layer)

    # Side fold creases (classic lower envelope triangles)
    mid_x = (env_x0 + env_x1) // 2
    flap_tip_y = env_y0 + int(env_h * 0.56)
    edraw.polygon(
        [(env_x0 + 18, env_y1 - 14), (mid_x, flap_tip_y - 26), (env_x1 - 18, env_y1 - 14)],
        fill=(226, 239, 255, 220),
    )
    edraw.line([(env_x0 + 16, env_y1 - 14), (mid_x - 10, flap_tip_y - 24)], fill=(56, 114, 178, 170), width=14)
    edraw.line([(env_x1 - 16, env_y1 - 14), (mid_x + 10, flap_tip_y - 24)], fill=(56, 114, 178, 170), width=14)

    # Top blue-gradient flap
    flap_mask = Image.new("L", (env_w, env_h), 0)
    fmdraw = ImageDraw.Draw(flap_mask)
    fmdraw.rounded_rectangle([0, 0, env_w - 1, env_h - 1], radius=env_radius, fill=255)
    tri_mask = Image.new("L", (env_w, env_h), 0)
    ImageDraw.Draw(tri_mask).polygon(
        [(0, 0), (env_w, 0), (env_w, 28), (env_w // 2 + 12, int(env_h * 0.56)), (env_w // 2 - 12, int(env_h * 0.56)), (0, 28)],
        fill=255,
    )
    # Intersect rounded rect and flap triangle
    final_flap_mask = Image.new("L", (env_w, env_h), 0)
    px_b = flap_mask.load()
    px_t = tri_mask.load()
    px_f = final_flap_mask.load()
    for y in range(env_h):
        for x in range(env_w):
            px_f[x, y] = min(px_b[x, y], px_t[x, y])

    # Subtle flap shadow on envelope body
    flap_shadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(flap_shadow).polygon(
        [(env_x0 + 10, env_y0 + 28), (mid_x, flap_tip_y + 22), (env_x1 - 10, env_y0 + 28)],
        fill=(18, 60, 120, 72),
    )
    flap_shadow = flap_shadow.filter(ImageFilter.GaussianBlur(radius=14))
    env_layer.alpha_composite(flap_shadow)

    flap_grad = create_diagonal_gradient(
        (env_w, env_h),
        c1=(30, 114, 214, 255),   # #1E72D6 rich Windows blue
        c2=(74, 155, 239, 255),   # #4A9BEF sky blue
        c3=(135, 194, 250, 255),  # #87C2FA light blue edge
    )
    env_layer.paste(flap_grad, (env_x0, env_y0), final_flap_mask)

    # Crisp flap inner white highlight line
    edraw.line([(env_x0 + 24, env_y0 + 18), (env_x1 - 24, env_y0 + 18)], fill=(255, 255, 255, 120), width=10)
    # Flap V border
    edraw.line([(env_x0 + 14, env_y0 + 20), (mid_x, flap_tip_y)], fill=(21, 75, 138, 255), width=20)
    edraw.line([(env_x1 - 14, env_y0 + 20), (mid_x, flap_tip_y)], fill=(21, 75, 138, 255), width=20)

    # Outer envelope navy border
    edraw.rounded_rectangle(
        [env_x0, env_y0, env_x1, env_y1],
        radius=env_radius,
        outline=(21, 75, 138, 255),
        width=26,
    )

    # Inner crisp highlight border
    edraw.rounded_rectangle(
        [env_x0 + 22, env_y0 + 22, env_x1 - 22, env_y1 - 22],
        radius=env_radius - 16,
        outline=(255, 255, 255, 135),
        width=8,
    )

    # Small mail status bars on upper-right of envelope (subtle detail)
    # Kept clean so it stays legible at 16x16.

    base.alpha_composite(env_layer)

    # --- 3. Metallic Golden Padlock (lower-left/center) ---
    lock_cx = 368
    lock_body_x0, lock_body_y0 = 188, 560
    lock_body_x1, lock_body_y1 = 548, 868
    lock_w = lock_body_x1 - lock_body_x0
    lock_h = lock_body_y1 - lock_body_y0

    # Lock shadow
    lshadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    lsd = ImageDraw.Draw(lshadow)
    lsd.rounded_rectangle(
        [lock_body_x0 + 12, lock_body_y0 + 22, lock_body_x1 + 12, lock_body_y1 + 22],
        radius=46,
        fill=(14, 30, 56, 120),
    )
    lsd.arc(
        [lock_cx - 104 + 10, 392 + 18, lock_cx + 104 + 10, 628 + 18],
        start=180,
        end=360,
        fill=(14, 30, 56, 100),
        width=48,
    )
    lshadow = lshadow.filter(ImageFilter.GaussianBlur(radius=16))
    base.alpha_composite(lshadow)

    lock_layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ldraw = ImageDraw.Draw(lock_layer)

    # Padlock shackle (metallic steel-silver classic Windows look)
    shackle_box = [lock_cx - 108, 390, lock_cx + 108, 636]
    # Dark outer outline
    ldraw.arc(shackle_box, start=180, end=360, fill=(52, 74, 98, 255), width=66)
    ldraw.rectangle([lock_cx - 108, 510, lock_cx - 42, 578], fill=(52, 74, 98, 255))
    ldraw.rectangle([lock_cx + 42, 510, lock_cx + 108, 578], fill=(52, 74, 98, 255))
    # Bright steel inner arc
    inner_shackle = [lock_cx - 94, 404, lock_cx + 94, 622]
    ldraw.arc(inner_shackle, start=180, end=360, fill=(214, 224, 236, 255), width=38)
    ldraw.rectangle([lock_cx - 94, 510, lock_cx - 56, 578], fill=(214, 224, 236, 255))
    ldraw.rectangle([lock_cx + 56, 510, lock_cx + 94, 578], fill=(214, 224, 236, 255))
    # Specular highlight on shackle
    spec_shackle = [lock_cx - 86, 412, lock_cx + 86, 614]
    ldraw.arc(spec_shackle, start=198, end=325, fill=(255, 255, 255, 220), width=12)

    # Padlock golden body
    gold_mask = Image.new("L", (lock_w, lock_h), 0)
    ImageDraw.Draw(gold_mask).rounded_rectangle([0, 0, lock_w - 1, lock_h - 1], radius=44, fill=255)
    gold_grad = create_diagonal_gradient(
        (lock_w, lock_h),
        c1=(255, 232, 130, 255),  # #FFE882 sunlit gold
        c2=(245, 184, 46, 255),   # #F5B82E classic metallic gold
        c3=(196, 128, 12, 255),   # #C4800C deep brass
    )
    # Vertical sheen band
    sheen = Image.new("RGBA", (lock_w, lock_h), (0, 0, 0, 0))
    ImageDraw.Draw(sheen).rectangle([int(lock_w * 0.16), 0, int(lock_w * 0.36), lock_h], fill=(255, 250, 210, 75))
    gold_grad.alpha_composite(sheen)

    lock_layer.paste(gold_grad, (lock_body_x0, lock_body_y0), gold_mask)

    # Horizontal metallic grooves across padlock (subtle Windows padlock feel)
    for gy in (636, 792):
        ldraw.line([(lock_body_x0 + 28, gy), (lock_body_x1 - 28, gy)], fill=(176, 118, 10, 65), width=6)

    # Lock border & bevel
    ldraw.rounded_rectangle(
        [lock_body_x0, lock_body_y0, lock_body_x1, lock_body_y1],
        radius=44,
        outline=(132, 82, 6, 255),
        width=22,
    )
    ldraw.rounded_rectangle(
        [lock_body_x0 + 18, lock_body_y0 + 18, lock_body_x1 - 18, lock_body_y1 - 18],
        radius=30,
        outline=(255, 248, 200, 150),
        width=8,
    )

    # Keyhole
    kh_cy = 696
    ldraw.ellipse([lock_cx - 38, kh_cy - 38, lock_cx + 38, kh_cy + 38], fill=(92, 54, 4, 255))
    ldraw.polygon(
        [(lock_cx - 22, kh_cy + 10), (lock_cx + 22, kh_cy + 10), (lock_cx + 34, kh_cy + 94), (lock_cx - 34, kh_cy + 94)],
        fill=(92, 54, 4, 255),
    )
    # Keyhole inner rim highlight
    ldraw.ellipse([lock_cx - 26, kh_cy - 26, lock_cx + 26, kh_cy + 26], outline=(255, 224, 128, 70), width=4)

    base.alpha_composite(lock_layer)

    # --- 4. Magnifying Glass (lower-right diagnostic emblem) ---
    glass_cx, glass_cy = 694, 656
    glass_r = 166
    rim_w = 34

    # Handle vector (42 degrees toward lower-right)
    angle = math.radians(44)
    hx0 = glass_cx + int(math.cos(angle) * (glass_r - 4))
    hy0 = glass_cy + int(math.sin(angle) * (glass_r - 4))
    hx1 = glass_cx + int(math.cos(angle) * (glass_r + 178))
    hy1 = glass_cy + int(math.sin(angle) * (glass_r + 178))

    # Drop shadow for magnifying glass
    gshadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gsd = ImageDraw.Draw(gshadow)
    gsd.line([(hx0 + 10, hy0 + 20), (hx1 + 10, hy1 + 20)], fill=(10, 28, 52, 125), width=76)
    gsd.ellipse([hx1 - 28, hy1 - 18, hx1 + 48, hy1 + 58], fill=(10, 28, 52, 125))
    gsd.ellipse(
        [glass_cx - glass_r - 8 + 10, glass_cy - glass_r - 8 + 20, glass_cx + glass_r + 8 + 10, glass_cy + glass_r + 8 + 20],
        fill=(10, 28, 52, 110),
    )
    gshadow = gshadow.filter(ImageFilter.GaussianBlur(radius=16))
    base.alpha_composite(gshadow)

    glass_layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glass_layer)

    # Handle outer dark navy/slate grip
    gdraw.line([(hx0, hy0), (hx1, hy1)], fill=(24, 52, 82, 255), width=80)
    gdraw.ellipse([hx0 - 40, hy0 - 40, hx0 + 40, hy0 + 40], fill=(24, 52, 82, 255))
    gdraw.ellipse([hx1 - 40, hy1 - 40, hx1 + 40, hy1 + 40], fill=(24, 52, 82, 255))
    # Handle metallic blue inner grip
    gdraw.line([(hx0, hy0), (hx1, hy1)], fill=(58, 108, 156, 255), width=48)
    gdraw.ellipse([hx1 - 24, hy1 - 24, hx1 + 24, hy1 + 24], fill=(58, 108, 156, 255))
    # Handle highlight
    off_x = int(math.sin(angle) * 10)
    off_y = int(-math.cos(angle) * 10)
    gdraw.line([(hx0 + off_x, hy0 + off_y), (hx1 + off_x, hy1 + off_y)], fill=(154, 200, 240, 190), width=14)

    # Translucent lens interior
    lens_r = glass_r - rim_w // 2
    gdraw.ellipse(
        [glass_cx - lens_r, glass_cy - lens_r, glass_cx + lens_r, glass_cy + lens_r],
        fill=(212, 240, 255, 192),
    )

    # Check/shield wave glyph inside lens (suggests TLS/health verification)
    glint_mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(glint_mask).ellipse(
        [glass_cx - lens_r, glass_cy - lens_r, glass_cx + lens_r, glass_cy + lens_r],
        fill=255,
    )
    glint = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gld = ImageDraw.Draw(glint)
    gld.ellipse(
        [glass_cx - lens_r - 20, glass_cy - lens_r - 40, glass_cx + int(lens_r * 0.6), glass_cy + int(lens_r * 0.15)],
        fill=(255, 255, 255, 145),
    )
    glass_layer.paste(glint, (0, 0), glint_mask)

    # Crisp dark-green TLS checkmark inside the magnifying lens
    check_pts = [
        (glass_cx - 66, glass_cy + 4),
        (glass_cx - 18, glass_cy + 54),
        (glass_cx + 76, glass_cy - 52),
    ]
    gdraw.line(check_pts, fill=(14, 122, 68, 255), width=32, joint="curve")
    gdraw.ellipse([check_pts[0][0] - 16, check_pts[0][1] - 16, check_pts[0][0] + 16, check_pts[0][1] + 16], fill=(14, 122, 68, 255))
    gdraw.ellipse([check_pts[2][0] - 16, check_pts[2][1] - 16, check_pts[2][0] + 16, check_pts[2][1] + 16], fill=(14, 122, 68, 255))

    # Lens metallic rim (outer navy + middle steel blue + crisp inner glint)
    gdraw.ellipse(
        [glass_cx - glass_r, glass_cy - glass_r, glass_cx + glass_r, glass_cy + glass_r],
        outline=(24, 58, 96, 255),
        width=rim_w + 18,
    )
    gdraw.ellipse(
        [glass_cx - glass_r, glass_cy - glass_r, glass_cx + glass_r, glass_cy + glass_r],
        outline=(118, 168, 214, 255),
        width=rim_w - 6,
    )
    gdraw.arc(
        [glass_cx - glass_r, glass_cy - glass_r, glass_cx + glass_r, glass_cy + glass_r],
        start=200,
        end=315,
        fill=(240, 248, 255, 220),
        width=10,
    )

    base.alpha_composite(glass_layer)
    return base


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    ico_path = repo_root / "src" / "SmtpTlsAnalyzer.App" / "Assets" / "app.ico"
    preview_path = repo_root / "docs" / "app-icon-preview.png"

    ico_path.parent.mkdir(parents=True, exist_ok=True)
    preview_path.parent.mkdir(parents=True, exist_ok=True)

    master = draw_icon(1024)

    # Preview 256x256
    preview = master.resize((256, 256), Image.Resampling.LANCZOS)
    preview.save(preview_path, format="PNG")

    # Multi-resolution ICO for Windows Explorer, taskbar, and WinForms window header
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    master.save(ico_path, format="ICO", sizes=sizes)

    print(f"Generated icon: {ico_path} ({ico_path.stat().st_size} bytes)")
    print(f"Generated preview: {preview_path} ({preview_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
