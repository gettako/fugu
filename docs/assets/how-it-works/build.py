"""Build the hand-drawn "How it works" animation for the README.

Usage: python3 build.py <out-dir>

Writes how-it-works-light.gif and how-it-works-dark.gif. Needs cairosvg, Pillow, ffmpeg and the
Caveat font (SIL OFL 1.1, https://github.com/google/fonts/tree/main/ofl/caveat) installed where
fontconfig can find it. Every frame is drawn from code, so a change here and a rebuild is all an
edit takes.
"""
import math, os, random, shutil, subprocess, sys, tempfile
import cairosvg

OUT = sys.argv[1]
W, H = 960, 500
SCALE = 0.84            # output width 806 px, fits GitHub's README column
FPS = 15
BOIL = 2                # frames per hand-drawn variant; three variants cycle ("line boil")
HAND = "Caveat"

# Colors from Tako's docs theme (gettako/tako docs/style.css), so the animation sits on the docs
# page and the README without a visible box. Same palette as Tako's own How it works animation.
THEMES = {
    "light": dict(bg="#ffffff", ink="#1d293d", muted="#4f5d73", accent="#c25a3c", fill="#ffffff", soft="#eef2f6", face="#1d293d"),
    "dark":  dict(bg="#111a2c", ink="#f1f5f9", muted="#a3b0c4", accent="#e8805f", fill="#1a2438", soft="#1f2a40", face="#0a1120"),
}

# ------------------------------------------------------------------ timeline (seconds)
S1, S2, S3, END = 0.0, 3.6, 8.2, 12.0

def clamp(v, a=0.0, b=1.0): return max(a, min(b, v))
def prog(t, a, b): return clamp((t - a) / (b - a))
def ease(p): return p * p * (3 - 2 * p)
def lerp(a, b, p): return a + (b - a) * p

# ------------------------------------------------------------------ hand-drawn pen
class Pen:
    def __init__(self, seed): self.r = random.Random(seed)
    def j(self, a=1.6): return self.r.uniform(-a, a)
    def _path(self, d, col, w, p, dash, op=1.0):
        da = ' stroke-dasharray="9 8"' if dash else ""
        return (f'<path d="{d}" fill="none" stroke="{col}" stroke-width="{w if p == 0 else w * 0.6:.1f}" '
                f'stroke-linecap="round" stroke-linejoin="round" opacity="{(1 if p == 0 else 0.5) * op:.2f}"{da}/>')
    def line(self, x1, y1, x2, y2, col, w=2.2, passes=2, dash=False, op=1.0):
        out = ""
        for p in range(passes):
            mx, my = (x1 + x2) / 2 + self.j(2.5), (y1 + y2) / 2 + self.j(2.5)
            d = f"M{x1 + self.j():.1f} {y1 + self.j():.1f} Q{mx:.1f} {my:.1f} {x2 + self.j():.1f} {y2 + self.j():.1f}"
            out += self._path(d, col, w, p, dash, op)
        return out
    def curve(self, pts, col, w=2.2, dash=False, passes=2):
        out = ""
        for p in range(passes):
            q = [(x + self.j(), y + self.j()) for x, y in pts]
            d = f"M{q[0][0]:.1f} {q[0][1]:.1f} C" + " ".join(f"{x:.1f} {y:.1f}" for x, y in q[1:])
            out += self._path(d, col, w, p, dash)
        return out
    def head(self, x, y, ang, col, w=2.2, s=12):
        a1, a2 = ang + math.radians(150), ang - math.radians(150)
        return (self.line(x, y, x + s * math.cos(a1), y + s * math.sin(a1), col, w, 1) +
                self.line(x, y, x + s * math.cos(a2), y + s * math.sin(a2), col, w, 1))
    def arrow(self, x1, y1, x2, y2, col, w=1.8):
        return self.line(x1, y1, x2, y2, col, w) + self.head(x2, y2, math.atan2(y2 - y1, x2 - x1), col, w)
    def rect(self, x, y, w, h, col, fill=None, sw=2.2):
        s = f'<path d="M{x + 3} {y + 2} L{x + w - 2} {y + 3} L{x + w + 1} {y + h - 2} L{x + 2} {y + h + 1} Z" fill="{fill}"/>' if fill else ""
        o = 5
        return (s + self.line(x - o, y, x + w + o, y, col, sw) + self.line(x + w, y - o, x + w, y + h + o, col, sw) +
                self.line(x + w + o, y + h, x - o, y + h, col, sw) + self.line(x, y + h + o, x, y - o, col, sw))
    def circle(self, cx, cy, r, col, sw=2.2, fill="none", dash=False):
        out = ""
        for p in range(2):
            n, start = 14, self.r.uniform(0, 6.28)
            pts = [(cx + (r + self.j(1.4)) * math.cos(start + i * 2 * math.pi / n),
                    cy + (r + self.j(1.4)) * math.sin(start + i * 2 * math.pi / n)) for i in range(n + 2)]
            d = f"M{pts[0][0]:.1f} {pts[0][1]:.1f} " + " ".join(f"L{x:.1f} {y:.1f}" for x, y in pts[1:])
            if p == 0 and fill != "none":
                out += f'<path d="{d}" fill="{fill}"/>'
            out += self._path(d, col, sw, p, dash)
        return out

def text(x, y, s, col, size=26, anchor="middle", weight=500, op=1.0, rot=0):
    tr = f' transform="rotate({rot} {x} {y})"' if rot else ""
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-family="{HAND}" font-size="{size}" font-weight="{weight}" '
            f'fill="{col}" text-anchor="{anchor}" opacity="{op:.2f}"{tr}>{s}</text>')

# ------------------------------------------------------------------ cast
def visitor(pen, x, y, t):
    s = pen.circle(x, y - 26, 14, t["ink"])
    s += pen.curve([(x - 26, y + 18), (x - 24, y - 6), (x + 24, y - 6), (x + 26, y + 18)], t["ink"])
    s += pen.line(x - 6, y - 24, x - 5, y - 23, t["ink"], 3, 1) + pen.line(x + 5, y - 24, x + 6, y - 23, t["ink"], 3, 1)
    s += pen.curve([(x - 6, y - 19), (x - 3, y - 15), (x + 3, y - 15), (x + 6, y - 19)], t["ink"], 1.8, passes=1)
    return s + text(x, y + 46, "visitor", t["muted"], 24)

def attacker(pen, x, y, t, typing=0.0):
    s = f'<path d="M{x - 22} {y + 4} C{x - 26} {y - 30} {x - 10} {y - 52} {x} {y - 54} C{x + 10} {y - 52} {x + 26} {y - 30} {x + 22} {y + 4} Z" fill="{t["soft"]}"/>'
    s += pen.curve([(x - 22, y + 4), (x - 26, y - 30), (x - 10, y - 52), (x, y - 54)], t["ink"])
    s += pen.curve([(x, y - 54), (x + 10, y - 52), (x + 26, y - 30), (x + 22, y + 4)], t["ink"])
    s += f'<ellipse cx="{x}" cy="{y - 22}" rx="11" ry="14" fill="{t["face"]}"/>'
    s += f'<circle cx="{x - 4}" cy="{y - 24}" r="2" fill="{t["accent"]}"/><circle cx="{x + 4}" cy="{y - 24}" r="2" fill="{t["accent"]}"/>'
    s += pen.curve([(x - 34, y + 20), (x - 30, y + 2), (x + 30, y + 2), (x + 34, y + 20)], t["ink"])
    s += pen.rect(x - 22, y + 4, 44, 22, t["ink"], fill=t["fill"], sw=1.8)
    s += text(x, y + 21, "&lt;/&gt;", t["accent"], 18, op=0.45 + 0.55 * typing)
    return s + text(x, y + 56, "attacker", t["muted"], 24)

SPINES = [((13.43, 9.52), (13.17, 6.54)), ((9.21, 11.61), (7, 9.58)), ((7.5, 16), (4.5, 16)),
          ((9.21, 20.39), (7, 22.42)), ((13.43, 22.48), (13.17, 25.46))]

def fugu(pen, x, y, size, t, puff=1.0, sleep=0.0, shake=0.0):
    """The Fugu mark, drawn by hand. puff grows the spines; sleep fades it to a dozing outline."""
    x += shake
    k = size / 32
    asleep = sleep > 0.5
    col_b = t["muted"] if asleep else t["ink"]
    col_s = t["muted"] if asleep else t["accent"]
    def P(px, py): return x + (px - 16) * k, y + (py - 16) * k
    cx, cy = P(14, 16)
    g = pen.circle(cx, cy, 6.5 * k, col_b, 3, fill=t["fill"], dash=asleep)
    a, b, c = P(28, 11.75), P(22.25, 16), P(28, 20.25)
    g += pen.line(*a, *b, col_s, 3, 1) + pen.line(*b, *c, col_s, 3, 1)
    if not asleep:
        for (x1, y1), (x2, y2) in SPINES:
            g += pen.line(*P(x1, y1), *P(14 + (x2 - 14) * puff, 16 + (y2 - 16) * puff), col_s, 3, 1)
    ex, ey = P(16, 14.5)
    g += pen.line(ex - 4, ey, ex + 4, ey, col_b, 2.4, 1) if asleep else f'<circle cx="{ex:.1f}" cy="{ey:.1f}" r="3" fill="{col_b}"/>'
    return g

def bubble(pen, x, y, s, t, hot=False, op=1.0):
    if op <= 0: return ""
    w = 13 * len(s) + 24
    col = t["accent"] if hot else t["ink"]
    out = pen.rect(x, y, w, 38, col, fill=t["fill"], sw=2)
    out += pen.line(x + 18, y + 38, x + 8, y + 52, col, 2, 1) + pen.line(x + 8, y + 52, x + 32, y + 38, col, 2, 1)
    out += text(x + w / 2, y + 27, s, col, 26)
    return f'<g opacity="{op:.2f}">{out}</g>'

def envelope(pen, x, y, t, hot=False, label=None, label_op=1.0):
    col = t["accent"] if hot else t["ink"]
    s = pen.rect(x - 16, y - 11, 32, 22, col, fill=t["fill"], sw=2)
    s += pen.line(x - 16, y - 11, x, y + 2, col, 1.6, 1) + pen.line(x, y + 2, x + 16, y - 11, col, 1.6, 1)
    if label and label_op > 0: s += text(x, y - 22, label, col, 22, op=label_op)
    return s

def bez(p, pts):
    (x0, y0), (x1, y1), (x2, y2), (x3, y3) = pts
    u = 1 - p
    return (u**3 * x0 + 3 * u * u * p * x1 + 3 * u * p * p * x2 + p**3 * x3,
            u**3 * y0 + 3 * u * u * p * y1 + 3 * u * p * p * y2 + p**3 * y3)

def along(p, legs):
    """Position along straight legs [(x1,y1,x2,y2),...] for overall progress p, by length."""
    lens = [math.hypot(c - a, d - b) for a, b, c, d in legs]
    dist = p * sum(lens)
    for (a, b, c, d), L in zip(legs, lens):
        if dist <= L or L == lens[-1]:
            q = clamp(dist / L)
            return lerp(a, c, q), lerp(b, d, q)
        dist -= L
    return legs[-1][2], legs[-1][3]

AROUND = [(280, 300), (300, 450), (770, 450), (790, 310)]   # Traefik's way around Fugu
BOUNCE = [(450, 310), (390, 370), (270, 385), (215, 362)]   # blocked request, back to the attacker
IN_V = (112, 182, 214, 248)
IN_A = (120, 360, 214, 280)
TO_FUGU = (346, 262, 430, 262)
TO_APP = (560, 262, 732, 262)

# ------------------------------------------------------------------ one frame
def frame(t, th, variant):
    pen = Pen(variant)               # static drawing boils through a few variants
    dyn = Pen(100 + variant)         # moving parts
    s = f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}"><rect width="{W}" height="{H}" fill="{th["bg"]}"/>'

    # scene state
    scene = 1 if t < S2 else 2 if t < S3 else 3
    cap = {1: ("1", "a normal visit: Fugu asks CrowdSec, then lets it in"),
           2: ("2", "an attack, in block mode: CrowdSec says no, Fugu answers 403"),
           3: ("3", "Fugu is down? Traefik sends traffic around it, unchecked")}[scene]
    t0 = {1: S1, 2: S2, 3: S3}[scene]
    lt = t - t0
    cap_op = ease(prog(lt, 0, 0.3)) * (1 - ease(prog(t, {1: S2, 2: S3, 3: END}[scene] - 0.25, {1: S2, 2: S3, 3: END}[scene])))
    s += text(40, 50, cap[0], th["accent"], 30, "start", 700, cap_op)
    s += text(70, 50, cap[1], th["ink"], 32, "start", 600, cap_op)

    puff, shake, sleep = 1.0, 0.0, 0.0
    if scene == 2:
        pp = ease(prog(lt, 2.0, 2.3)) * (1 - ease(prog(lt, 3.9, 4.3)))
        puff = 1 + 0.5 * pp
        if 2.0 <= lt <= 2.7: shake = 3 * math.sin(lt * 60)
    if scene == 3:
        sleep = ease(prog(lt, 0.1, 0.4)) * (1 - ease(prog(lt, 3.3, 3.6)))

    # static drawing
    s += visitor(pen, 80, 175, th)
    s += attacker(pen, 80, 370, th, typing=(0.5 + 0.5 * math.sin(lt * 18)) if scene == 2 and lt < 0.6 else 0.0)
    s += pen.rect(220, 230, 120, 64, th["ink"], fill=th["fill"]) + text(280, 272, "Traefik", th["ink"], 30)
    s += pen.rect(420, 92, 170, 60, th["ink"], fill=th["fill"]) + text(505, 131, "CrowdSec", th["ink"], 30)
    s += pen.arrow(*IN_V, th["muted"]) + pen.arrow(*IN_A, th["muted"]) + pen.arrow(*TO_FUGU[:2], 418, 262, th["muted"])
    s += pen.line(492, 154, 492, 206, th["muted"], 1.6) + pen.line(512, 206, 512, 154, th["muted"], 1.6)
    s += pen.arrow(590, 262, 732, 262, th["muted"])
    around_hot = scene == 3 and 0.9 <= lt <= 3.3
    col_ar = th["accent"] if around_hot else th["muted"]
    s += pen.curve(AROUND, col_ar, 2.4 if around_hot else 1.6, dash=True) + pen.head(790, 310, math.radians(-80), col_ar, 2)
    s += text(545, 478, "Traefik's way around", col_ar, 22)

    # service, lights up when a request arrives
    lit = 0.0
    if scene == 1: lit = ease(prog(lt, 2.4, 2.6)) * (1 - ease(prog(lt, 3.1, 3.5)))
    if scene == 3: lit = ease(prog(lt, 2.8, 3.0)) * (1 - ease(prog(lt, 3.4, 3.8)))
    s += pen.rect(740, 222, 150, 80, th["accent"] if lit > 0.5 else th["ink"], fill=th["fill"])
    for i in range(3):
        s += pen.line(760, 242 + i * 18, 870 - (1 - lit) * 0, 242 + i * 18, th["accent"] if lit > 0.5 else th["muted"], 1.6, 1)
    s += text(815, 210, "your service", th["ink"], 28)

    # Fugu
    s += fugu(dyn, 500, 262, 150, th, puff=puff, sleep=sleep, shake=shake)
    s += text(500, 352, "Fugu", th["muted"] if sleep > 0.5 else th["ink"], 30, weight=700)

    # scene 1: a normal visit
    if scene == 1:
        ping = prog(lt, 1.1, 1.5)
        if 0 < ping < 1:
            s += f'<circle cx="502" cy="{lerp(206, 154, ping if ping < 0.5 else 1 - ping) :.1f}" r="5" fill="{th["ink"]}"/>'
        s += bubble(dyn, 610, 70, "looks fine", th, op=ease(prog(lt, 1.4, 1.6)) * (1 - ease(prog(lt, 3.0, 3.3))))
        p_in = ease(prog(lt, 0.2, 1.1))
        p_out = ease(prog(lt, 1.7, 2.4))
        if lt < 1.7 and p_in > 0:
            x, y = along(p_in, [IN_V, TO_FUGU])
            s += envelope(dyn, x, y, th)
        elif 1.7 <= lt < 2.5:
            s += envelope(dyn, lerp(570, 732, p_out), 262, th)

    # scene 2: an attack
    if scene == 2:
        ping = prog(lt, 1.4, 1.8)
        if 0 < ping < 1:
            s += f'<circle cx="502" cy="{lerp(206, 154, ping if ping < 0.5 else 1 - ping):.1f}" r="5" fill="{th["accent"]}"/>'
        s += bubble(dyn, 610, 70, "SQL injection!", th, hot=True, op=ease(prog(lt, 1.7, 1.9)) * (1 - ease(prog(lt, 4.0, 4.4))))
        p_in = ease(prog(lt, 0.4, 1.4))
        p_back = ease(prog(lt, 2.2, 3.0))
        if 0 < p_in and lt < 2.2:
            x, y = along(p_in, [IN_A, TO_FUGU])
            s += envelope(dyn, x, y, th, hot=True, label="?id=1' OR 1=1", label_op=1 - prog(x, 320, 360))
        elif 2.2 <= lt < 3.0:
            x, y = bez(p_back, BOUNCE)
            s += envelope(dyn, x, y, th, hot=True)
        stamp = prog(lt, 3.0, 3.15)
        if stamp > 0:
            sc = lerp(1.6, 1.0, ease(stamp))
            op = ease(stamp) * (1 - ease(prog(lt, 4.1, 4.5)))
            s += (f'<g opacity="{op:.2f}" transform="translate(186 421) rotate(-12) scale({sc:.2f}) translate(-186 -421)">'
                  + dyn.rect(140, 398, 92, 46, th["accent"], sw=3) + text(186, 432, "403", th["accent"], 38, weight=700) + "</g>")

    # scene 3: Fugu is down
    if scene == 3:
        if 0.4 < lt < 3.3:
            for i, (dx, dy, sz) in enumerate(((585, 215, 26), (603, 195, 32), (625, 171, 38))):
                ph = (lt * 0.9 + i * 0.33) % 1.0
                s += text(dx + ph * 8, dy - ph * 14, "z", th["muted"], sz, op=math.sin(ph * math.pi))
        p_in = ease(prog(lt, 0.4, 1.0))
        p_ar = prog(lt, 1.0, 2.9)
        if 0 < p_in and lt < 1.0:
            x, y = along(p_in, [IN_V])
            s += envelope(dyn, x, y, th)
        elif 1.0 <= lt < 2.95:
            x, y = bez(ease(p_ar), AROUND)
            s += envelope(dyn, x, y, th)

    return s + "</svg>"

# ------------------------------------------------------------------ render
def build(theme, path):
    tmp = tempfile.mkdtemp(prefix="fugu-hiw-")
    try:
        n = int(END * FPS)
        for i in range(n):
            svg = frame(i / FPS, THEMES[theme], (i // BOIL) % 3)
            cairosvg.svg2png(bytestring=svg.encode(), write_to=os.path.join(tmp, f"f{i:04d}.png"),
                             output_width=int(W * SCALE), output_height=int(H * SCALE))
        pal = os.path.join(tmp, "palette.png")
        inp = ["-framerate", str(FPS), "-i", os.path.join(tmp, "f%04d.png")]
        subprocess.run(["ffmpeg", "-v", "error", "-y", *inp, "-vf", "palettegen=max_colors=48:stats_mode=full", pal], check=True)
        subprocess.run(["ffmpeg", "-v", "error", "-y", *inp, "-i", pal, "-lavfi", "paletteuse=dither=none",
                        "-loop", "0", path], check=True)
    finally:
        shutil.rmtree(tmp)

if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    for theme in THEMES:
        build(theme, os.path.join(OUT, f"how-it-works-{theme}.gif"))
        print(theme, os.path.getsize(os.path.join(OUT, f"how-it-works-{theme}.gif")), "bytes")
