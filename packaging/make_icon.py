"""生成应用图标（packaging/AppIcon.png / .ico / .icns）。

需要 Pillow（仅构建时依赖）：pip install pillow
用法：python packaging/make_icon.py
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from PIL import Image, ImageDraw

SIZE = 1024
ROOT = Path(__file__).resolve().parent


def rounded_mask(size: int, box: tuple[int, int, int, int], radius: int) -> Image.Image:
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle(box, radius=radius, fill=255)
    return mask


def vertical_gradient(size: int, top: tuple[int, int, int], bottom: tuple[int, int, int]) -> Image.Image:
    grad = Image.new("RGB", (1, size))
    for y in range(size):
        t = y / max(1, size - 1)
        grad.putpixel((0, y), tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3)))
    return grad.resize((size, size))


def build_icon() -> Image.Image:
    icon = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))

    # 圆角绿色底板（微信绿渐变）
    bg_box = (100, 100, 924, 924)
    bg = vertical_gradient(SIZE, (31, 211, 107), (5, 168, 79)).convert("RGBA")
    icon.paste(bg, (0, 0), rounded_mask(SIZE, bg_box, 190))

    # 顶部柔和高光
    highlight = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    hd = ImageDraw.Draw(highlight)
    hd.ellipse((40, -260, 984, 420), fill=(255, 255, 255, 26))
    highlight.putalpha(Image.composite(highlight.getchannel("A"), Image.new("L", (SIZE, SIZE), 0), rounded_mask(SIZE, bg_box, 190)))
    icon = Image.alpha_composite(icon, highlight)

    # 后面一张倾斜的半透明照片卡片
    back = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    ImageDraw.Draw(back).rounded_rectangle((286, 256, 738, 708), radius=56, fill=(255, 255, 255, 92))
    back = back.rotate(-9, resample=Image.BICUBIC, center=(512, 512))
    icon = Image.alpha_composite(icon, back)

    # 前面的白色相框
    front_box = (260, 296, 764, 760)
    ImageDraw.Draw(icon).rounded_rectangle(front_box, radius=56, fill=(255, 255, 255, 255))

    # 相框内的风景
    art = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    ad = ImageDraw.Draw(art)
    inner = (292, 328, 732, 728)
    ad.rounded_rectangle(inner, radius=34, fill=(231, 248, 238, 255))
    ad.ellipse((588, 376, 684, 472), fill=(255, 197, 61, 255))
    ad.polygon([(240, 760), (414, 512), (566, 690), (622, 624), (790, 760)], fill=(11, 179, 91, 255))
    ad.polygon([(438, 760), (566, 604), (680, 706), (706, 682), (800, 760)], fill=(7, 193, 96, 255))
    clip = rounded_mask(SIZE, inner, 34)
    icon.paste(art, (0, 0), Image.composite(art.getchannel("A"), Image.new("L", (SIZE, SIZE), 0), clip))

    # 相框底部小圆点装饰（轮播指示）
    dot = ImageDraw.Draw(icon)
    for i in range(3):
        cx = 470 + i * 42
        color = (7, 193, 96, 255) if i == 0 else (190, 214, 201, 255)
        dot.ellipse((cx - 9, 738 - 9, cx + 9, 738 + 9), fill=color)

    return icon


def main() -> None:
    icon = build_icon()
    png_path = ROOT / "AppIcon.png"
    icon.save(png_path)

    ico_sizes = [16, 24, 32, 48, 64, 128, 256]
    icon.save(ROOT / "AppIcon.ico", format="ICO", sizes=[(s, s) for s in ico_sizes])

    iconset = ROOT / "AppIcon.iconset"
    if iconset.exists():
        shutil.rmtree(iconset)
    iconset.mkdir()
    for base in (16, 32, 128, 256, 512):
        small = icon.resize((base, base), Image.LANCZOS)
        small.save(iconset / f"icon_{base}x{base}.png")
        double = icon.resize((base * 2, base * 2), Image.LANCZOS)
        double.save(iconset / f"icon_{base}x{base}@2x.png")
    subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(ROOT / "AppIcon.icns")], check=True)
    shutil.rmtree(iconset)
    print("已生成:", png_path, ROOT / "AppIcon.icns", ROOT / "AppIcon.ico")


if __name__ == "__main__":
    main()
