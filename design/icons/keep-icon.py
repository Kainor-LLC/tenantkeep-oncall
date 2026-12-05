#!/usr/bin/env python3
"""
TenantKeep On-Call icon: a keep with a keyhole gate and a drawbridge, inside a shield, on
the navy field. Decided 2026-10-25. This script is the source; there is no design file.

Flat geometry only, four colours, no gradients, no shadows: Icon Composer applies the
Liquid Glass material itself, so the layers must stay flat. The geometry was measured
from the chosen candidate at 1024 and is written as coordinates on a 1024 canvas; every
shape is drawn supersampled and downsampled, so it regenerates clean at any size.

Layers, back to front: field, shield, keep (with the keyhole cut out of it so the shield
shows through), drawbridge.

The same geometry also makes TenantKeep Menu Bar's images, written under <outdir>/mac/:
the macOS app icon (the artwork on a rounded rectangle inside Apple's macOS icon grid, with
a transparent margin) and the menu bar glyph, a one-colour template image with a second
copy that carries the attention dot. Nothing is written outside <outdir>.

Usage:  python3 keep-icon.py [outdir] [--reference FILE.png]
        --reference prints how far the render is from a reference composite, as the
        fraction of pixels that differ by more than a little. Needs numpy.
Deps:   Pillow (numpy only for --reference)

Judge at 29 px, not at 1024: look at proof-strip-keep.png after any change.
"""
import json
import os
import sys
from PIL import Image, ImageDraw

NAVY = (0x16, 0x23, 0x3A)
STEEL_LIFTED = (0x6E, 0x96, 0xC2)
CAP = (0xEE, 0xF3, 0xF8)

SS = 4  # supersample factor

# ---------------------------------------------------------------- geometry, 1024 canvas

# The shield: a shallow chevron top from (162, 206) to the peak at (520, 114) and down to
# (861, 206), then sides that curve inward to the point at the bottom. The sides are the
# measured edge, every 25 px, which is faithful and regenerates exactly.
SHIELD_LEFT = [(162, 210), (162, 235), (163, 260), (165, 285), (166, 310), (169, 335), (172, 360),
               (176, 385), (180, 410), (185, 435), (190, 460), (196, 485), (203, 510), (210, 535),
               (218, 560), (227, 585), (236, 610), (247, 635), (258, 660), (271, 685), (284, 710),
               (299, 735), (315, 760), (333, 785), (353, 810), (377, 835), (404, 860), (439, 885),
               (505, 910), (512, 912)]
SHIELD_RIGHT = [(861, 210), (861, 235), (860, 260), (858, 285), (857, 310), (854, 335), (851, 360),
                (847, 385), (843, 410), (838, 435), (833, 460), (827, 485), (820, 510), (813, 535),
                (805, 560), (796, 585), (787, 610), (776, 635), (765, 660), (752, 685), (739, 710),
                (724, 735), (708, 760), (690, 785), (670, 810), (646, 835), (619, 860), (584, 885),
                (519, 910), (512, 912)]
SHIELD = [(162, 206), (520, 114), (861, 206)] + SHIELD_RIGHT + list(reversed(SHIELD_LEFT))

# The keep: two tall outer merlons, two shorter inner ones, a body, and a flared base.
MERLONS = [
    (330, 200, 413, 284),   # outer left
    (610, 200, 693, 284),   # outer right
    (433, 242, 500, 284),   # inner left
    (523, 242, 589, 284),   # inner right
]
BODY = (330, 284, 693, 586)
BASE = [(330, 586), (693, 586), (750, 669), (273, 669)]

# The keyhole, cut out of the keep: a circle and a tapering slot that meets the base.
KEYHOLE_CIRCLE = (511.5, 410, 53)                      # cx, cy, r
KEYHOLE_SLOT = [(479, 460), (544, 460), (560, 586), (463, 586)]

# The drawbridge continues the slot downward, in the field colour.
DRAWBRIDGE = [(462, 586), (561, 586), (601, 683), (422, 683)]


def _scale(points, s):
    return [(x * s, y * s) for x, y in points]


def layer_shield(size):
    S = size * SS
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(img).polygon(_scale(SHIELD, S / 1024), fill=STEEL_LIFTED + (255,))
    return img.resize((size, size), Image.LANCZOS)


def layer_keep(size):
    S = size * SS
    k = S / 1024
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    for x0, y0, x1, y1 in MERLONS:
        d.rectangle([x0 * k, y0 * k, x1 * k, y1 * k], fill=CAP + (255,))
    x0, y0, x1, y1 = BODY
    d.rectangle([x0 * k, y0 * k, x1 * k, y1 * k], fill=CAP + (255,))
    d.polygon(_scale(BASE, k), fill=CAP + (255,))
    # The keyhole is a hole, not a paint: erase to transparent so the shield shows through.
    cx, cy, r = KEYHOLE_CIRCLE
    d.ellipse([(cx - r) * k, (cy - r) * k, (cx + r) * k, (cy + r) * k], fill=(0, 0, 0, 0))
    d.polygon(_scale(KEYHOLE_SLOT, k), fill=(0, 0, 0, 0))
    return img.resize((size, size), Image.LANCZOS)


def layer_drawbridge(size):
    S = size * SS
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(img).polygon(_scale(DRAWBRIDGE, S / 1024), fill=NAVY + (255,))
    return img.resize((size, size), Image.LANCZOS)


def compose(size):
    """The flat icon. RGB, no alpha: the App Store rejects an icon with one."""
    img = Image.new("RGBA", (size, size), NAVY + (255,))
    for layer in (layer_shield(size), layer_keep(size), layer_drawbridge(size)):
        img.alpha_composite(layer)
    return img.convert("RGB")


CONTENTS_JSON = json.dumps({
    "images": [{"filename": "AppIcon-TenantKeep-1024.png", "idiom": "universal", "platform": "ios", "size": "1024x1024"}],
    "info": {"author": "xcode", "version": 1},
}, indent=2) + "\n"

PROOF_SIZES = [180, 120, 87, 60, 29]


def emit_appiconset(out):
    d = os.path.join(out, "AppIcon.appiconset")
    os.makedirs(d, exist_ok=True)
    compose(1024).save(os.path.join(d, "AppIcon-TenantKeep-1024.png"))
    with open(os.path.join(d, "Contents.json"), "w") as f:
        f.write(CONTENTS_JSON)


def emit_iconcomposer_layers(out):
    """Transparent 1024 layers for Icon Composer, back to front, flat colour."""
    d = os.path.join(out, "iconcomposer-keep")
    os.makedirs(d, exist_ok=True)
    Image.new("RGB", (1024, 1024), NAVY).save(os.path.join(d, "0-background.png"))
    layer_shield(1024).save(os.path.join(d, "1-shield.png"))
    layer_keep(1024).save(os.path.join(d, "2-keep.png"))
    layer_drawbridge(1024).save(os.path.join(d, "3-drawbridge.png"))


def emit_entra_logo(out):
    """Entra app registration logo, 215 px, under 100 KB."""
    compose(215).save(os.path.join(out, "entra-logo-215.png"), optimize=True)


def emit_proof_strip(out):
    strip_w = sum(PROOF_SIZES) + 44 * len(PROOF_SIZES)
    strip = Image.new("RGB", (strip_w, 230), (0xF5, 0xF5, 0xF7))
    x = 22
    for s in PROOF_SIZES:
        strip.paste(compose(s), (x, (230 - s) // 2))
        x += s + 44
    strip.save(os.path.join(out, "proof-strip-keep.png"))


# ---------------------------------------------------------------- TenantKeep Menu Bar, macOS

# Apple's macOS app icon grid, on the same 1024 canvas: the icon body is an 824 square,
# centred, so 100 of transparent margin on each side, with a corner radius of 185.4. The
# artwork goes inside the body exactly as it sits on the iOS field, scaled by 824/1024.
MAC_BODY = 824
MAC_MARGIN = (1024 - MAC_BODY) / 2
MAC_CORNER = 185.4
MAC_ICON_SIZES = [16, 32, 128, 256, 512]


def _place(points, k, ox, oy):
    return [(ox + x * k, oy + y * k) for x, y in points]


def _rect(box, k, ox, oy):
    x0, y0, x1, y1 = box
    return [ox + x0 * k, oy + y0 * k, ox + x1 * k, oy + y1 * k]


def _circle(c, k, ox, oy):
    cx, cy, r = c
    return [ox + (cx - r) * k, oy + (cy - r) * k, ox + (cx + r) * k, oy + (cy + r) * k]


def _keep(d, k, ox, oy, fill):
    for m in MERLONS:
        d.rectangle(_rect(m, k, ox, oy), fill=fill)
    d.rectangle(_rect(BODY, k, ox, oy), fill=fill)
    d.polygon(_place(BASE, k, ox, oy), fill=fill)


def _keyhole(d, k, ox, oy, fill):
    d.ellipse(_circle(KEYHOLE_CIRCLE, k, ox, oy), fill=fill)
    d.polygon(_place(KEYHOLE_SLOT, k, ox, oy), fill=fill)


def mac_app_icon(size):
    """The macOS app icon at `size` pixels: the four flat colours on a rounded rectangle,
    transparent outside it, as macOS icons are drawn. RGBA: a Mac icon keeps its alpha."""
    ss = max(SS, 2048 // size)          # small sizes get more supersampling
    S = size * ss
    u = S / 1024                        # pixels per unit of the 1024 grid
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    m = MAC_MARGIN * u
    d.rounded_rectangle([m, m, S - m, S - m], radius=MAC_CORNER * u, fill=NAVY + (255,))
    k = u * MAC_BODY / 1024             # the 1024 artwork, scaled into the body
    d.polygon(_place(SHIELD, k, m, m), fill=STEEL_LIFTED + (255,))
    _keep(d, k, m, m, CAP + (255,))
    # The keyhole is a hole in the keep, so the shield shows through it.
    _keyhole(d, k, m, m, STEEL_LIFTED + (255,))
    d.polygon(_place(DRAWBRIDGE, k, m, m), fill=NAVY + (255,))
    return img.resize((size, size), Image.LANCZOS)


# The menu bar glyph, drawn on an 18 pt square. The shield is solid, the keep is cut out of
# it, the keyhole is solid inside the cut, and the drawbridge is cut out below the keep.
GLYPH_PT = 18
GLYPH_SHIELD_PT = 16                    # the shield's height in points
SHIELD_X = (162, 861)
SHIELD_Y = (114, 912)
# The attention dot: solid, top right, with a transparent ring between it and the shield.
# 4 pt across in the canvas's top right corner, so at 1x and 2x it fills whole pixels, and
# its 1 pt ring stops short of the outer right merlon.
GLYPH_DOT_CENTRE_PT = (16.0, 2.0)
GLYPH_DOT_RADIUS_PT = 2.0
GLYPH_DOT_RING_PT = 1.0


def menu_bar_glyph(scale, attention=False):
    """The glyph's coverage as an L image, GLYPH_PT * scale pixels square."""
    ss = 16
    S = GLYPH_PT * scale * ss
    pt = S / GLYPH_PT                   # pixels per point at the supersampled size
    k = GLYPH_SHIELD_PT * pt / (SHIELD_Y[1] - SHIELD_Y[0])
    ox = S / 2 - (SHIELD_X[0] + SHIELD_X[1]) / 2 * k
    oy = (GLYPH_PT - GLYPH_SHIELD_PT) / 2 * pt - SHIELD_Y[0] * k
    m = Image.new("L", (S, S), 0)
    d = ImageDraw.Draw(m)
    d.polygon(_place(SHIELD, k, ox, oy), fill=255)
    _keep(d, k, ox, oy, 0)
    _keyhole(d, k, ox, oy, 255)
    d.polygon(_place(DRAWBRIDGE, k, ox, oy), fill=0)
    if attention:
        cx, cy = GLYPH_DOT_CENTRE_PT[0] * pt, GLYPH_DOT_CENTRE_PT[1] * pt
        ring = (GLYPH_DOT_RADIUS_PT + GLYPH_DOT_RING_PT) * pt
        dot = GLYPH_DOT_RADIUS_PT * pt
        d.ellipse([cx - ring, cy - ring, cx + ring, cy + ring], fill=0)
        d.ellipse([cx - dot, cy - dot, cx + dot, cy + dot], fill=255)
    # BOX averages the supersampled pixels, so the alpha is exact coverage with no ringing.
    return m.resize((GLYPH_PT * scale, GLYPH_PT * scale), Image.BOX)


def glyph_image(scale, attention=False):
    """Black with alpha, as a template image is: macOS uses only the alpha."""
    cover = menu_bar_glyph(scale, attention)
    img = Image.new("RGBA", cover.size, (0, 0, 0, 0))
    img.putalpha(cover)
    return img


def _mac_icon_filename(size, scale):
    return "AppIcon-Mac-%d%s.png" % (size, "@2x" if scale == 2 else "")


def emit_mac_appiconset(out):
    d = os.path.join(out, "mac", "AppIcon.appiconset")
    os.makedirs(d, exist_ok=True)
    images = []
    for size in MAC_ICON_SIZES:
        for scale in (1, 2):
            name = _mac_icon_filename(size, scale)
            mac_app_icon(size * scale).save(os.path.join(d, name))
            images.append({"filename": name, "idiom": "mac", "scale": "%dx" % scale,
                           "size": "%dx%d" % (size, size)})
    with open(os.path.join(d, "Contents.json"), "w") as f:
        f.write(json.dumps({"images": images, "info": {"author": "xcode", "version": 1}}, indent=2) + "\n")


def emit_menu_bar_glyph(out, attention=False):
    name = "MenuBarGlyphAttention" if attention else "MenuBarGlyph"
    d = os.path.join(out, "mac", name + ".imageset")
    os.makedirs(d, exist_ok=True)
    images = []
    for scale in (1, 2):
        filename = "%s%s.png" % (name, "@2x" if scale == 2 else "")
        glyph_image(scale, attention).save(os.path.join(d, filename))
        images.append({"filename": filename, "idiom": "universal", "scale": "%dx" % scale})
    contents = {"images": images, "info": {"author": "xcode", "version": 1},
                "properties": {"template-rendering-intent": "template"}}
    with open(os.path.join(d, "Contents.json"), "w") as f:
        f.write(json.dumps(contents, indent=2) + "\n")


def emit_mac_proof(out):
    """Not shipped. The app icon at 16, 32 and 128 px on light and dark, and the glyph and
    its attention copy at 18 px on a dark and a light menu bar, each shown actual size and
    enlarged four times so the pixels can be judged."""
    rows = []
    for bg in ((0xF5, 0xF5, 0xF7), (0x1E, 0x1E, 0x22)):
        row = Image.new("RGB", (16 + 32 + 128 + 16 * 4 + 32 * 4 + 6 * 24, 160), bg)
        x = 24
        for s in (16, 32, 128):
            row.paste(mac_app_icon(s), (x, (160 - s) // 2), mac_app_icon(s))
            x += s + 24
        for s in (16, 32):
            big = mac_app_icon(s).resize((s * 4, s * 4), Image.NEAREST)
            row.paste(big, (x, (160 - s * 4) // 2), big)
            x += s * 4 + 24
        rows.append(row)
    for bg, fg in (((0x28, 0x28, 0x2E), (255, 255, 255)), ((0xEC, 0xEC, 0xEC), (0, 0, 0))):
        row = Image.new("RGB", rows[0].size, bg)
        x = 24
        for attention in (False, True):
            for scale in (1, 2):
                cover = menu_bar_glyph(scale, attention)
                n = cover.size[0]
                row.paste(Image.new("RGB", cover.size, fg), (x, (160 - n) // 2), cover)
                x += n + 16
            big = menu_bar_glyph(1, attention).resize((18 * 6, 18 * 6), Image.NEAREST)
            row.paste(Image.new("RGB", big.size, fg), (x, (160 - 108) // 2), big)
            x += 108 + 32
        rows.append(row)
    sheet = Image.new("RGB", (rows[0].width, sum(r.height for r in rows)))
    y = 0
    for r in rows:
        sheet.paste(r, (0, y))
        y += r.height
    sheet.save(os.path.join(out, "mac", "proof-mac.png"))


def compare(reference):
    import numpy as np
    a = np.asarray(compose(1024)).astype(int)
    b = np.asarray(Image.open(reference).convert("RGB").resize((1024, 1024))).astype(int)
    differs = (np.abs(a - b).max(axis=2) > 24)
    return float(differs.mean())


def main():
    out = "./keep-icon-out"
    reference = None
    args = sys.argv[1:]
    while args:
        a = args.pop(0)
        if a == "--reference":
            reference = args.pop(0)
        else:
            out = a
    os.makedirs(out, exist_ok=True)
    emit_appiconset(out)
    emit_iconcomposer_layers(out)
    emit_entra_logo(out)
    emit_proof_strip(out)
    emit_mac_appiconset(out)
    emit_menu_bar_glyph(out)
    emit_menu_bar_glyph(out, attention=True)
    emit_mac_proof(out)
    print("wrote", out)
    if reference:
        print("pixels differing from the reference by more than a little: %.3f%%" % (compare(reference) * 100))


if __name__ == "__main__":
    main()
