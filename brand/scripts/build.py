"""Build the Fugu "Puff" logo kit (Laut palette): SVG masters, PNG exports and platform icons.

Usage: python3 build.py <out-dir>
"""
import io, json, os, sys
import cairosvg
import uharfbuzz as hb
from fontTools.ttLib import TTFont
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.boundsPen import BoundsPen
from fontTools.pens.transformPen import TransformPen
from PIL import Image

OUT = sys.argv[1]
FONT = os.environ.get("FUGU_FONT", "/usr/share/fonts/opentype/inter/Inter-Medium.otf")

BRAND = "#c25a3c"       # rust spines and tail, on light backgrounds (shared with Tako)
BRAND_ON_DARK = "#e8805f"
INK = "#1d3b4f"         # deep sea body and wordmark, on light backgrounds
SLATE = "#0f2433"       # deep sea: icon tile background
SLATE_DEEP = "#07141d"  # iOS dark icon
LIGHT = "#dcebf0"       # sea foam: body and wordmark on dark backgrounds
PAGE_LIGHT = "#eef3f4"  # shallows: light backgrounds for the logo

# ---------------------------------------------------------------- the mark
# Drawn on the same 32 unit grid as Tako's Branch, strokes 3.5 wide, round caps.
# A round body; five short spines on its front half, facing the way traffic comes from;
# a fin for a tail at the back, toward the service it protects.
BODY_PATH = "M7.5 16a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0 -13 0"
SPINES_PATH = "M13.43 9.52L13.17 6.54M9.21 11.61L7 9.58M7.5 16L4.5 16M9.21 20.39L7 22.42M13.43 22.48L13.17 25.46"
TAIL_PATH = "M28 11.75L22.25 16L28 20.25"
ARM_WIDTH = 3.5
V0, V1 = 2.25, 29.75
VW = V1 - V0

def mark_elements(body, spines):
    st = f'fill="none" stroke-width="{ARM_WIDTH}" stroke-linecap="round" stroke-linejoin="round"'
    return (f'<path d="{TAIL_PATH}" {st} stroke="{spines}"/><path d="{SPINES_PATH}" {st} stroke="{spines}"/>'
            f'<path d="{BODY_PATH}" {st} stroke="{body}"/>')

# ---------------------------------------------------------------- wordmark
def wordmark(text="Fugu", size=23.0, tracking_em=-0.02):
    blob = hb.Blob.from_file_path(FONT)
    font = hb.Font(hb.Face(blob))
    buf = hb.Buffer(); buf.add_str(text); buf.guess_segment_properties()
    hb.shape(font, buf, {"kern": True, "liga": True})
    tt = TTFont(FONT); gs = tt.getGlyphSet(); order = tt.getGlyphOrder()
    s = size / tt["head"].unitsPerEm
    x = 0.0; parts = []; bp = BoundsPen(gs)
    fmt = lambda v: ("%.2f" % v).rstrip("0").rstrip(".")
    for i, (info, pos) in enumerate(zip(buf.glyph_infos, buf.glyph_positions)):
        g = gs[order[info.codepoint]]
        m = (s, 0, 0, -s, x + pos.x_offset * s, -pos.y_offset * s)
        pen = SVGPathPen(gs, ntos=fmt); g.draw(TransformPen(pen, m)); parts.append(pen.getCommands())
        g.draw(TransformPen(bp, m))
        x += pos.x_advance * s + (tracking_em * size if i < len(buf.glyph_infos) - 1 else 0)
    cap = tt["OS/2"].sCapHeight * s
    return " ".join(parts), bp.bounds, cap   # bounds: xmin, ymin, xmax, ymax (y down)

WM_D, (WX0, WY0, WX1, WY1), WM_CAP = wordmark()
WM_W = WX1 - WX0

# ---------------------------------------------------------------- compositions
def svg(vb, body, w=None, h=None, label="Fugu"):
    dims = f' width="{w}" height="{h}"' if w else ""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{vb}"{dims} '
            f'role="img" aria-label="{label}">{body}</svg>\n')

def c(v):
    return ("%.2f" % v).rstrip("0").rstrip(".")

def mark_svg(square, arm, pad=0):
    # tight to the visible mark, optional padding in grid units
    return svg(f"{c(V0 - pad)} {c(V0 - pad)} {c(VW + 2 * pad)} {c(VW + 2 * pad)}", mark_elements(square, arm))

# Horizontal lockup: mark 24 tall, caps centred on it, 13 units from mark to text.
H_GAP = 11
def lockup_h_svg(square, arm, word):
    tx = V1 + H_GAP - WX0
    ty = 16 + WM_CAP / 2
    right = V1 + H_GAP + WM_W
    body = mark_elements(square, arm) + f'<path transform="translate({c(tx)} {c(ty)})" d="{WM_D}" fill="{word}"/>'
    return svg(f"{c(V0)} {c(V0)} {c(right - V0)} {c(VW)}", body)

# Stacked lockup: mark 1.5x over the wordmark, both centred.
S_SCALE = 1.25
S_GAP = 8
def lockup_s_svg(square, arm, word):
    mark_w = VW * S_SCALE
    width = max(mark_w, WM_W)
    mx = (width - mark_w) / 2 - V0 * S_SCALE
    wx = (width - WM_W) / 2 - WX0
    wy = mark_w + S_GAP + WM_CAP
    height = wy + WY1
    body = (f'<g transform="translate({c(mx)} {c(-V0 * S_SCALE)}) scale({S_SCALE})">{mark_elements(square, arm)}</g>'
            f'<path transform="translate({c(wx)} {c(wy)})" d="{WM_D}" fill="{word}"/>')
    return svg(f"0 0 {c(width)} {c(height)}", body)

def wordmark_svg(word):
    return svg(f"{c(WX0)} {c(-WM_CAP)} {c(WM_W)} {c(WY1 + WM_CAP)}", f'<path d="{WM_D}" fill="{word}"/>')

# Tiles. `vis` is the share of the tile that the visible mark spans.
def tile_svg(size, bg, square, arm, vis, radius=None, inset=0.0, label="Fugu"):
    """Square tile `size` px; rounded rect inset by `inset` share with `radius` share of its side."""
    inner = size * (1 - 2 * inset)
    off = size * inset
    rect = ""
    if bg:
        if radius is None:
            rect = f'<rect width="{size}" height="{size}" fill="{bg}"/>'
        elif radius == "circle":
            rect = f'<circle cx="{c(size/2)}" cy="{c(size/2)}" r="{c(inner/2)}" fill="{bg}"/>'
        else:
            rect = (f'<rect x="{c(off)}" y="{c(off)}" width="{c(inner)}" height="{c(inner)}" '
                    f'rx="{c(inner * radius)}" fill="{bg}"/>')
    k = inner * vis / VW          # px per grid unit
    t = size / 2 - 16 * k         # grid centre (16,16) to tile centre
    body = rect + f'<g transform="translate({c(t)} {c(t)}) scale({c(k)})">{mark_elements(square, arm)}</g>'
    return svg(f"0 0 {size} {size}", body, label=label)

# Small tile for 16 to 48px: the 32 grid fills the tile, so edges stay on whole pixels.
def small_tile_svg(bg=SLATE, square=LIGHT, arm=BRAND_ON_DARK):
    return svg("0 0 32 32", f'<rect width="32" height="32" rx="7" fill="{bg}"/>'
               f'<g transform="translate(3.2 3.2) scale(0.8)">{mark_elements(square, arm)}</g>')

# ---------------------------------------------------------------- writing
def path(*p):
    full = os.path.join(OUT, *p); os.makedirs(os.path.dirname(full), exist_ok=True); return full

def write(rel, text):
    with open(path(*rel.split("/")), "w") as f:
        f.write(text)

def png(svg_text, rel, w=None, h=None):
    cairosvg.svg2png(bytestring=svg_text.encode(), write_to=path(*rel.split("/")), output_width=w, output_height=h)

def png_img(svg_text, size):
    return Image.open(io.BytesIO(cairosvg.svg2png(bytestring=svg_text.encode(), output_width=size, output_height=size))).convert("RGBA")

THEMES = {
    "light": (INK, BRAND, INK),           # for light backgrounds
    "dark": (LIGHT, BRAND_ON_DARK, LIGHT),  # for dark backgrounds
    "mono-black": ("#000000", "#000000", "#000000"),
    "mono-white": ("#ffffff", "#ffffff", "#ffffff"),
    "mono-current": ("currentColor", "currentColor", "currentColor"),
}

def build_masters():
    for theme, (sq, arm, word) in THEMES.items():
        write(f"svg/mark/fugu-mark-{theme}.svg", mark_svg(sq, arm))
        write(f"svg/lockup-horizontal/fugu-lockup-horizontal-{theme}.svg", lockup_h_svg(sq, arm, word))
        write(f"svg/lockup-stacked/fugu-lockup-stacked-{theme}.svg", lockup_s_svg(sq, arm, word))
        write(f"svg/wordmark/fugu-wordmark-{theme}.svg", wordmark_svg(word))
        if theme == "mono-current":
            continue
        for s in (16, 32, 48, 64, 128, 256, 512, 1024):
            png(mark_svg(sq, arm), f"png/mark/{theme}/fugu-mark-{theme}-{s}.png", w=s, h=s)
        for hgt in (24, 32, 48, 64, 128, 256):
            png(lockup_h_svg(sq, arm, word), f"png/lockup-horizontal/{theme}/fugu-lockup-horizontal-{theme}-h{hgt}.png", h=hgt)
        for wd in (128, 256, 512, 1024):
            png(lockup_s_svg(sq, arm, word), f"png/lockup-stacked/{theme}/fugu-lockup-stacked-{theme}-w{wd}.png", w=wd)
        for hgt in (24, 48, 96):
            png(wordmark_svg(word), f"png/wordmark/{theme}/fugu-wordmark-{theme}-h{hgt}.png", h=hgt)
    write("svg/app-icon/fugu-icon-small-tile.svg", small_tile_svg())

def icon_for(size, big):
    """Tile icon at `size` px: the small tile up to 48px, the roomy tile above."""
    if size <= 48:
        return small_tile_svg()
    return tile_svg(size, SLATE, LIGHT, BRAND_ON_DARK, vis=0.56, radius=0.2237, inset=0.0)

def build_web():
    write("web/favicon.svg", small_tile_svg())
    imgs = [png_img(small_tile_svg(), s) for s in (16, 32, 48)]
    imgs[-1].save(path("web", "favicon.ico"), sizes=[(16, 16), (32, 32), (48, 48)], append_images=imgs[:-1])
    for s in (16, 32):
        png(small_tile_svg(), f"web/favicon-{s}.png", w=s, h=s)
    # Apple touch icon: opaque square, iOS rounds it.
    png(tile_svg(180, SLATE, LIGHT, BRAND_ON_DARK, vis=0.56), "web/apple-touch-icon.png", w=180, h=180)
    png(icon_for(192, True), "web/icon-192.png", w=192, h=192)
    png(icon_for(512, True), "web/icon-512.png", w=512, h=512)
    # Maskable: full bleed, mark inside the 80% safe circle.
    png(tile_svg(512, SLATE, LIGHT, BRAND_ON_DARK, vis=0.46), "web/icon-maskable-512.png", w=512, h=512)
    write("web/safari-pinned-tab.svg", mark_svg("#000000", "#000000"))
    write("web/site.webmanifest", json.dumps({
        "name": "Fugu", "short_name": "Fugu",
        "icons": [
            {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png"},
            {"src": "/icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
        ],
        "theme_color": SLATE, "background_color": PAGE_LIGHT, "display": "standalone",
    }, indent=2) + "\n")
    write("web/head-snippet.html", (
        '<link rel="icon" href="/favicon.ico" sizes="48x48">\n'
        '<link rel="icon" href="/favicon.svg" type="image/svg+xml">\n'
        '<link rel="apple-touch-icon" href="/apple-touch-icon.png">\n'
        f'<link rel="mask-icon" href="/safari-pinned-tab.svg" color="{BRAND}">\n'
        '<link rel="manifest" href="/site.webmanifest">\n'
        f'<meta name="theme-color" content="{SLATE}">\n'))

def build_macos():
    # Apple's 1024 grid: an 824 px rounded square, 100 px in from each edge.
    big = lambda s: tile_svg(s, SLATE, LIGHT, BRAND_ON_DARK, vis=0.56, radius=0.2237, inset=100 / 1024)
    spec = [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)]
    for pt, scale in spec:
        px = pt * scale
        name = f"icon_{pt}x{pt}{'@2x' if scale == 2 else ''}.png"
        art = small_tile_svg() if px <= 32 else big(px)
        if px <= 32:   # keep Apple's margin at small sizes too
            inner = round(px * 824 / 1024)
            img = Image.new("RGBA", (px, px), (0, 0, 0, 0))
            img.paste(png_img(art, inner), ((px - inner) // 2, (px - inner) // 2))
            img.save(path("macos", "Fugu.iconset", name))
        else:
            png(art, f"macos/Fugu.iconset/{name}", w=px, h=px)
    png(big(1024), "macos/fugu-macos-1024.png", w=1024, h=1024)
    write("macos/fugu-macos.svg", big(1024))
    sizes = [16, 32, 64, 128, 256, 512, 1024]
    Image.open(path("macos", "fugu-macos-1024.png")).save(path("macos", "Fugu.icns"), sizes=[(s, s) for s in sizes])

def build_ios():
    d = "ios/AppIcon.appiconset"
    png(tile_svg(1024, SLATE, LIGHT, BRAND_ON_DARK, vis=0.56), f"{d}/AppIcon-1024.png", w=1024, h=1024)
    png(tile_svg(1024, SLATE_DEEP, LIGHT, BRAND_ON_DARK, vis=0.56), f"{d}/AppIcon-1024-dark.png", w=1024, h=1024)
    png(tile_svg(1024, "#000000", "#8e8e93", "#ffffff", vis=0.56), f"{d}/AppIcon-1024-tinted.png", w=1024, h=1024)
    # iOS icons may not have transparency.
    for n in ("AppIcon-1024.png", "AppIcon-1024-dark.png", "AppIcon-1024-tinted.png"):
        p = path(*d.split("/"), n); Image.open(p).convert("RGB").save(p)
    write(f"{d}/Contents.json", json.dumps({
        "images": [
            {"filename": "AppIcon-1024.png", "idiom": "universal", "platform": "ios", "size": "1024x1024"},
            {"appearances": [{"appearance": "luminosity", "value": "dark"}],
             "filename": "AppIcon-1024-dark.png", "idiom": "universal", "platform": "ios", "size": "1024x1024"},
            {"appearances": [{"appearance": "luminosity", "value": "tinted"}],
             "filename": "AppIcon-1024-tinted.png", "idiom": "universal", "platform": "ios", "size": "1024x1024"},
        ],
        "info": {"author": "xcode", "version": 1},
    }, indent=2) + "\n")

def vector_drawable(color_master, color_arms):
    # 108dp adaptive canvas; mark visual 48dp, inside the 66dp safe circle.
    k = 48 / VW
    t = 54 - 16 * k
    def p(d, col):
        return (f'        <path android:strokeColor="{col}" android:strokeWidth="{ARM_WIDTH}"\n'
                f'            android:strokeLineCap="round" android:strokeLineJoin="round"\n'
                f'            android:pathData="{d}"/>\n')
    return (f'''<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <group android:translateX="{c(t)}" android:translateY="{c(t)}" android:scaleX="{c(k)}" android:scaleY="{c(k)}">
''' + p(TAIL_PATH, color_arms) + p(SPINES_PATH, color_arms) + p(BODY_PATH, color_master) + """    </group>
</vector>
""")

def build_android():
    r = "android/res"
    write(f"{r}/drawable/ic_launcher_foreground.xml", vector_drawable(LIGHT, BRAND_ON_DARK))
    write(f"{r}/drawable/ic_launcher_monochrome.xml", vector_drawable("#FFFFFFFF", "#FFFFFFFF"))
    write(f"{r}/values/ic_launcher_background.xml",
          f'<?xml version="1.0" encoding="utf-8"?>\n<resources>\n    <color name="ic_launcher_background">{SLATE}</color>\n</resources>\n')
    adaptive = ('<?xml version="1.0" encoding="utf-8"?>\n'
                '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
                '    <background android:drawable="@color/ic_launcher_background"/>\n'
                '    <foreground android:drawable="@drawable/ic_launcher_foreground"/>\n'
                '    <monochrome android:drawable="@drawable/ic_launcher_monochrome"/>\n'
                '</adaptive-icon>\n')
    write(f"{r}/mipmap-anydpi-v26/ic_launcher.xml", adaptive)
    write(f"{r}/mipmap-anydpi-v26/ic_launcher_round.xml", adaptive)
    # Legacy launchers before Android 8.
    for dpi, s in (("mdpi", 48), ("hdpi", 72), ("xhdpi", 96), ("xxhdpi", 144), ("xxxhdpi", 192)):
        png(tile_svg(s, SLATE, LIGHT, BRAND_ON_DARK, vis=0.5, radius=0.18, inset=1 / 24), f"{r}/mipmap-{dpi}/ic_launcher.png", w=s, h=s)
        png(tile_svg(s, SLATE, LIGHT, BRAND_ON_DARK, vis=0.46, radius="circle", inset=1 / 24), f"{r}/mipmap-{dpi}/ic_launcher_round.png", w=s, h=s)
    # Google Play listing: 512 square, Play applies its own mask.
    png(tile_svg(512, SLATE, LIGHT, BRAND_ON_DARK, vis=0.5), "android/play-store-512.png", w=512, h=512)
    p = path("android", "play-store-512.png"); Image.open(p).convert("RGB").save(p)

def build_linux():
    for s in (16, 22, 24, 32, 48, 64, 128, 256, 512):
        art = small_tile_svg() if s <= 48 else tile_svg(s, SLATE, LIGHT, BRAND_ON_DARK, vis=0.56, radius=0.2237, inset=1 / 16)
        png(art, f"linux/hicolor/{s}x{s}/apps/fugu.png", w=s, h=s)
    write("linux/hicolor/scalable/apps/fugu.svg", tile_svg(512, SLATE, LIGHT, BRAND_ON_DARK, vis=0.56, radius=0.2237, inset=1 / 16))
    write("linux/hicolor/symbolic/apps/fugu-symbolic.svg", mark_svg("#bebebe", "#bebebe"))

def build_windows():
    sizes = (16, 24, 32, 48, 64, 128, 256)
    imgs = [png_img(icon_for(s, s > 48), s) for s in sizes]
    imgs[-1].save(path("windows", "fugu.ico"), sizes=[(s, s) for s in sizes], append_images=imgs[:-1])

def build_avatar():
    # Full-bleed square for org and profile avatars; the mark stays inside a circular crop.
    a = tile_svg(1024, SLATE, LIGHT, BRAND_ON_DARK, vis=0.5)
    write("avatar/fugu-avatar.svg", a)
    for s in (128, 256, 400, 460, 500, 512, 1024):
        png(a, f"avatar/fugu-avatar-{s}.png", w=s, h=s)
        p = path("avatar", f"fugu-avatar-{s}.png"); Image.open(p).convert("RGB").save(p)
    # Light variant, for places that show the avatar on a dark interface.
    b = tile_svg(1024, PAGE_LIGHT, INK, BRAND, vis=0.5)
    write("avatar/fugu-avatar-light.svg", b)
    for s in (400, 500, 1024):
        png(b, f"avatar/fugu-avatar-light-{s}.png", w=s, h=s)
        p = path("avatar", f"fugu-avatar-light-{s}.png"); Image.open(p).convert("RGB").save(p)

TAGLINE = "Friendly until threatened."
SOCIAL = [
    # name, width, height, lockup height, tagline size (0 = none)
    ("github-social-preview", 1280, 640, 96, 40),
    ("og-image", 1200, 630, 92, 38),
    ("x-header", 1500, 500, 88, 34),
    ("linkedin-banner", 1584, 396, 76, 30),
    ("facebook-cover", 1640, 624, 92, 36),
    ("youtube-banner", 2560, 1440, 120, 44),   # the TV-to-phone safe area is the centre 1546x423
    ("square-post", 1080, 1080, 110, 42),
    ("story", 1080, 1920, 120, 44),
]

def banner(w, h, lock_h, tag_size, bg=None, ink=None, arms=None, tag_color="#b9cfd7"):
    bg = bg or SLATE; ink = ink or LIGHT; arms = arms or BRAND_ON_DARK
    lock = lockup_h_svg(ink, arms, ink)
    inner = lock[lock.index(">") + 1: lock.rindex("</svg>")]
    vb = [float(v) for v in lock.split('viewBox="')[1].split('"')[0].split()]
    k = lock_h / vb[3]
    gap = lock_h * 0.55 if tag_size else 0
    block = lock_h + (gap + tag_size if tag_size else 0)
    top = (h - block) / 2
    body = (f'<rect width="{w}" height="{h}" fill="{bg}"/>'
            f'<g transform="translate({c((w - vb[2] * k) / 2)} {c(top)}) scale({c(k)}) translate({c(-vb[0])} {c(-vb[1])})">{inner}</g>')
    if tag_size:
        tag_d, (tx0, _, tx1, _), tcap = wordmark(TAGLINE, size=tag_size, tracking_em=-0.01)
        body += f'<path transform="translate({c((w - (tx1 - tx0)) / 2 - tx0)} {c(top + lock_h + gap + tcap)})" d="{tag_d}" fill="{tag_color}"/>'
    return svg(f"0 0 {w} {h}", body)

def build_social():
    for name, w, h, lh, ts in SOCIAL:
        s = banner(w, h, lh, ts)
        write(f"social/fugu-{name}.svg", s)
        png(s, f"social/fugu-{name}-{w}x{h}.png", w=w, h=h)
        p = path("social", f"fugu-{name}-{w}x{h}.png"); Image.open(p).convert("RGB").save(p)
    s = banner(1200, 630, 92, 38, bg=PAGE_LIGHT, ink=INK, arms=BRAND, tag_color="#4f6670")
    write("social/fugu-og-image-light.svg", s)
    png(s, "social/fugu-og-image-light-1200x630.png", w=1200, h=630)
    p = path("social", "fugu-og-image-light-1200x630.png"); Image.open(p).convert("RGB").save(p)


def build_previews():
    """Images for the README: the logo on real backgrounds, at real sizes."""
    bgs = [(PAGE_LIGHT, "light", "#4f6670"), ("#ffffff", "light", "#4f6670"), (SLATE, "dark", "#9fb7c1"),
           ("#1d293d", "dark", "#a3b0c4"), ("#111a2c", "dark", "#a3b0c4"), ("#ffffff", "mono", "#566379")]
    def themed(kind):
        if kind == "light": return INK, BRAND, INK
        if kind == "dark": return LIGHT, BRAND_ON_DARK, LIGHT
        return "#1d293d", "#1d293d", "#1d293d"
    def place(s, x, y, h, w):
        return s.replace("<svg ", f'<svg x="{c(x)}" y="{c(y)}" width="{c(w)}" height="{c(h)}" ', 1)
    def label(t, x, y, col, anchor="end"):
        return f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-family="Inter" font-size="12" fill="{col}">{t}</text>'
    W = 1200
    # Horizontal lockup on six backgrounds, four sizes.
    parts = []; Y = 0
    for bg, kind, col in bgs:
        sq, arm, word = themed(kind); lock = lockup_h_svg(sq, arm, word)
        vb = [float(v) for v in lock.split('viewBox="')[1].split('"')[0].split()]; r = vb[2] / vb[3]
        parts.append(f'<rect y="{Y}" width="{W}" height="130" fill="{bg}"/>'); x = 32
        for h in (22, 28, 32, 48):
            parts.append(place(lock, x, Y + 65 - h / 2, h, h * r)); x += h * r + 48
        parts.append(label(bg if kind != "mono" else "one color", W - 24, Y + 118, col)); Y += 130
    s = svg(f"0 0 {W} {Y}", "".join(parts)); write("previews/lockup-horizontal.svg", s); png(s, "previews/lockup-horizontal.png", w=W * 2)
    # Mark sizes and stacked lockup on the same backgrounds.
    parts = []; Y = 0
    for bg, kind, col in bgs:
        sq, arm, word = themed(kind)
        parts.append(f'<rect y="{Y}" width="{W}" height="150" fill="{bg}"/>'); x = 32
        for sz in (16, 22, 28, 32, 48, 96):
            parts.append(place(mark_svg(sq, arm), x, Y + 75 - sz / 2, sz, sz)); x += sz + 44
        st = lockup_s_svg(sq, arm, word); vb = [float(v) for v in st.split('viewBox="')[1].split('"')[0].split()]
        parts.append(place(st, x + 40, Y + 20, 110, 110 * vb[2] / vb[3]))
        parts.append(label(bg if kind != "mono" else "one color", W - 24, Y + 138, col)); Y += 150
    s = svg(f"0 0 {W} {Y}", "".join(parts)); write("previews/mark-sizes.svg", s); png(s, "previews/mark-sizes.png", w=W * 2)
    # App icons and avatars.
    tiles = [
        ("Favicon 16", small_tile_svg(), 16), ("Favicon 32", small_tile_svg(), 32), ("Favicon 48", small_tile_svg(), 48),
        ("Avatar", tile_svg(1024, SLATE, LIGHT, BRAND_ON_DARK, vis=0.5), 112),
        ("Avatar, light", tile_svg(1024, PAGE_LIGHT, INK, BRAND, vis=0.5), 112),
        ("macOS", tile_svg(1024, SLATE, LIGHT, BRAND_ON_DARK, vis=0.56, radius=0.2237, inset=100 / 1024), 112),
        ("iOS", tile_svg(1024, SLATE, LIGHT, BRAND_ON_DARK, vis=0.56, radius=0.2237), 112),
        ("Android", tile_svg(1024, SLATE, LIGHT, BRAND_ON_DARK, vis=0.46, radius="circle", inset=1 / 24), 112),
        ("iOS tinted", tile_svg(1024, "#000000", "#8e8e93", "#ffffff", vis=0.56, radius=0.2237), 112),
    ]
    parts = [f'<rect width="{W}" height="200" fill="#e2eaec"/>']; x = 32
    for name, t, sz in tiles:
        parts.append(place(t, x, 90 - sz / 2, sz, sz))
        parts.append(label(name, x + sz / 2, 176, "#3d5562", "middle")); x += max(sz, 80) + 28
    s = svg(f"0 0 {W} 200", "".join(parts)); write("previews/app-icons.svg", s); png(s, "previews/app-icons.png", w=W * 2)
    # Social images.
    parts = [f'<rect width="{W}" height="700" fill="#e2eaec"/>']
    for (name, w, h, lh, ts), (x, y, sw) in zip(
            [e for e in SOCIAL if e[0] in ("github-social-preview", "x-header", "linkedin-banner", "square-post", "story")],
            [(24, 24, 560), (616, 24, 560), (616, 244, 560), (24, 330, 340), (400, 330, 190)]):
        b = banner(w, h, lh, ts)
        parts.append(place(b, x, y, sw * h / w, sw))
        parts.append(label(f"{w} x {h}", x, y + sw * h / w + 18, "#3d5562", "start"))
    s = svg(f"0 0 {W} 700", "".join(parts)); write("previews/social.svg", s); png(s, "previews/social.png", w=W * 2)

# Theme colors: one named theme for each background the logo is shown on.
TOKEN_NAMES = ["background", "surface", "subtle", "line", "text", "text-muted", "logo-body", "logo-spines"]
THEMES_NAMED = [
    # id, title, mode, note, values in TOKEN_NAMES order
    ("shallows", "Shallows", "light", "Pale sea page. The default light theme.",
     ["#eef3f4", "#ffffff", "#e2eaec", "#cfdbdf", "#0f2433", "#4f6670", "#1d3b4f", "#c25a3c"]),
    ("paper", "Paper", "light", "Plain white page, for documents and print.",
     ["#ffffff", "#f5f8f9", "#edf2f3", "#dbe4e7", "#0f2433", "#4f6670", "#1d3b4f", "#c25a3c"]),
    ("deep", "Deep", "dark", "Deep sea. The default dark theme, and the icon tile.",
     ["#0f2433", "#173244", "#1e3d51", "#2a4d63", "#e6f0f3", "#9fb7c1", "#dcebf0", "#e8805f"]),
    ("slate", "Slate", "dark", "Tako console's slate frame.",
     ["#1d293d", "#26344b", "#2f3e57", "#3c4c66", "#f1f5f9", "#a3b0c4", "#dcebf0", "#e8805f"]),
    ("night", "Night", "dark", "Tako console's dark page.",
     ["#111a2c", "#1a2438", "#253149", "#2b3750", "#f1f5f9", "#a3b0c4", "#dcebf0", "#e8805f"]),
]

def build_tokens():
    def block(sel, vals, indent="  "):
        return [f"{sel} {{"] + [f"{indent}--fugu-{n}: {v};" for n, v in zip(TOKEN_NAMES, vals)] + ["}"]
    by_id = {t[0]: t for t in THEMES_NAMED}
    css = ["/* Fugu brand themes. Generated by scripts/build.py.",
           "   Default: shallows, or deep when the system is dark. Pick one with data-theme=\"shallows|paper|deep|slate|night\". */"]
    css += block(":root", by_id["shallows"][4]) + [""]
    css += ["@media (prefers-color-scheme: dark) {"] + ["  " + l for l in block(":root:not([data-theme])", by_id["deep"][4])] + ["}", ""]
    for tid, title, mode, note, vals in THEMES_NAMED:
        css += [f"/* {title} ({mode}): {note} */"] + block(f'[data-theme="{tid}"]', vals) + [""]
    css += ["/* Same as deep, for setups that toggle a .dark class. */"] + block(".dark", by_id["deep"][4]) + [""]
    write("tokens/colors.css", "\n".join(css))
    write("tokens/colors.json", json.dumps(
        {"default": {"light": "shallows", "dark": "deep"},
         "themes": {tid: {"name": title, "mode": mode, "note": note, "colors": dict(zip(TOKEN_NAMES, vals))}
                    for tid, title, mode, note, vals in THEMES_NAMED}}, indent=2) + "\n")

def build_palette_preview():
    W = 1200; parts = []; Y = 0; H = 290
    for tid, title, mode, note, vals in THEMES_NAMED:
        t = dict(zip(TOKEN_NAMES, vals))
        parts.append(f'<rect y="{Y}" width="{W}" height="{H}" fill="{t["background"]}"/>')
        parts.append(f'<text x="32" y="{Y + 42}" font-family="Inter" font-weight="500" font-size="20" fill="{t["text"]}">{title}</text>')
        parts.append(f'<text x="134" y="{Y + 42}" font-family="Inter" font-size="14" fill="{t["text-muted"]}">{mode}, data-theme=&quot;{tid}&quot;. {note}</text>')
        x = 32
        for n in TOKEN_NAMES:
            parts.append(f'<rect x="{x}" y="{Y + 62}" width="128" height="88" rx="11" fill="{t[n]}" stroke="{t["line"]}"/>')
            parts.append(f'<text x="{x}" y="{Y + 176}" font-family="Inter" font-weight="500" font-size="13" fill="{t["text"]}">{n}</text>')
            parts.append(f'<text x="{x}" y="{Y + 196}" font-family="Inter" font-size="13" fill="{t["text-muted"]}">{t[n]}</text>')
            x += 142
        lock = lockup_h_svg(t["logo-body"], t["logo-spines"], t["logo-body"])
        vb = [float(v) for v in lock.split('viewBox="')[1].split('"')[0].split()]
        parts.append(f'<rect x="32" y="{Y + 214}" width="{W - 64}" height="52" rx="11" fill="{t["surface"]}" stroke="{t["line"]}"/>')
        parts.append(lock.replace("<svg ", f'<svg x="48" y="{Y + 226}" height="28" width="{c(28 * vb[2] / vb[3])}" ', 1))
        parts.append(f'<text x="160" y="{Y + 245}" font-family="Inter" font-size="14" fill="{t["text"]}">Text on a surface</text>')
        parts.append(f'<text x="300" y="{Y + 245}" font-family="Inter" font-size="14" fill="{t["text-muted"]}">Muted text on a surface</text>')
        Y += H
    s = svg(f"0 0 {W} {Y}", "".join(parts)); write("previews/palette.svg", s); png(s, "previews/palette.png", w=W * 2)

if __name__ == "__main__":
    build_avatar(); build_masters(); build_web(); build_macos(); build_ios(); build_android(); build_linux(); build_windows(); build_social(); build_previews(); build_tokens(); build_palette_preview()
    print("wordmark", round(WM_W, 2), "cap", round(WM_CAP, 2))
