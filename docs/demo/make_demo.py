#!/usr/bin/env python3
"""Generate docs/demo/demo.svg, the README's animated demo (SMIL, no script).

The prompts are laplus's real ones (crates/laplus-core/src/gate/snapshots/);
items, sessions and values are made up.
Run: python3 docs/demo/make_demo.py
"""

from html import escape
from pathlib import Path

T = 29.0  # loop, seconds
W, H = 960, 560
MONO = "ui-monospace, 'SF Mono', Menlo, Consolas, monospace"
SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, Helvetica, Arial, sans-serif"

AMBER, GREEN, BLUE, PURPLE = "#f5a524", "#3fb950", "#58a6ff", "#d2a8ff"
SESSION = "myapp · 3f9a2c1e"

# ------------------------------------------------------------ animation helpers


def track(attr: str, pts: list, calc: str = "linear") -> str:
    """SMIL animation of `attr` through (time, value) points, looping every T."""
    assert all(a[0] <= b[0] for a, b in zip(pts, pts[1:])), pts
    if pts[0][0] > 0:
        pts.insert(0, (0.0, pts[0][1]))
    if pts[-1][0] < T:
        pts.append((T, pts[-1][1]))
    times = ";".join(f"{min(max(t / T, 0), 1):.4f}" for t, _ in pts)
    values = ";".join(str(v) for _, v in pts)
    return (f'<animate attributeName="{attr}" dur="{T}s" repeatCount="indefinite" '
            f'calcMode="{calc}" keyTimes="{times}" values="{values}"/>')


def window(start: float, end: float = T, fade: float = 0.3) -> str:
    """Visible from `start` to `end`, fading in and out."""
    assert start + fade <= end - (fade if end < T else 0) <= T, (start, end)
    pts: list[tuple[float, object]] = [(0, 0), (start, 0), (start + fade, 1)] if start > 0 else [(0, 1)]
    if end < T:
        pts += [(end - fade, 1), (end, 0)]
    return track("opacity", pts)


def rise(start: float, dy: float, dur: float = 0.45) -> str:
    """Slide up into place while fading in."""
    return (f'<animateTransform attributeName="transform" type="translate" dur="{T}s" '
            f'repeatCount="indefinite" calcMode="spline" '
            f'keyTimes="0;{start / T:.4f};{(start + dur) / T:.4f};1" values="0 {dy};0 {dy};0 0;0 0" '
            f'keySplines="0 0 1 1;0.2 0.8 0.2 1;0 0 1 1"/>')


def g(start: float, end: float, *parts: str, fade: float = 0.3, up: float = 0) -> str:
    inner = "".join(parts)
    if up:
        inner = f"<g>{rise(start, up)}{inner}</g>"
    return f'<g opacity="0">{window(start, end, fade)}{inner}</g>'


def text(x, y, s, *, size: float = 13, fill="#e6edf3", font=SANS, weight=400, anchor="start", extra=""):
    return (f'<text x="{x}" y="{y}" font-family="{font}" font-size="{size}" fill="{fill}" '
            f'font-weight="{weight}" text-anchor="{anchor}" xml:space="preserve" {extra}>{escape(s)}</text>')


_ids = 0


def uid(prefix: str) -> str:
    global _ids
    _ids += 1
    return f"{prefix}{_ids}"


# ------------------------------------------------------------ layout
NODES = {"agent": 160, "laplus": 480, "op": 800}
NY = 62  # node centre y
TX, TY, TW, TH = 24, 122, 500, 300  # terminal
PX, PY, PW, PH = 544, 122, 392, 300  # Mac / phone panel
CAP_Y = 458
BAR_Y = 498

defs: list[str] = []
out: list[str] = []


# ------------------------------------------------------------ header: the path a request takes
def node(key, label, sub, icon):
    x = NODES[key]
    return (f'<rect x="{x - 105}" y="{NY - 28}" width="210" height="56" rx="14" fill="#161b22" '
            f'stroke="#30363d" stroke-width="1.5"/>' + icon(x - 78, NY)
            + text(x - 52, NY - 3, label, size=15, weight=700, fill="#f0f6fc")
            + text(x - 52, NY + 15, sub, size=11.5, fill="#8b949e"))


def icon_term(x, y):
    return (f'<rect x="{x - 14}" y="{y - 12}" width="28" height="24" rx="5" fill="#0d1117" stroke="#8b949e"/>'
            + text(x - 8, y + 5, ">_", size=11, fill=GREEN, font=MONO, weight=700))


def icon_shield(x, y):
    return (f'<path d="M{x} {y - 15} l12 5 v8 c0 8 -6 13 -12 16 c-6 -3 -12 -8 -12 -16 v-8 z" fill="url(#brand)"/>'
            + text(x, y + 5, "+", size=15, fill="#fff", weight=800, anchor="middle"))


def icon_key(x, y):
    return (f'<circle cx="{x - 4}" cy="{y}" r="7" fill="none" stroke="{BLUE}" stroke-width="3"/>'
            f'<path d="M{x + 3} {y} h12 m-4 0 v5 m-4 -5 v4" stroke="{BLUE}" stroke-width="3" '
            f'fill="none" stroke-linecap="round"/>')


for a, b in (("agent", "laplus"), ("laplus", "op")):
    out.append(f'<line x1="{NODES[a] + 105}" y1="{NY}" x2="{NODES[b] - 105}" y2="{NY}" stroke="#30363d" '
               f'stroke-width="2" stroke-dasharray="4 5"/>')
out.append(node("agent", "Claude Code", "your coding agent", icon_term))
out.append(node("laplus", "laplus", "the approval gate", icon_shield))
out.append(node("op", "1Password", "your secrets", icon_key))


def status(label, color, start, end):
    """A pill under laplus: what it is doing with the request."""
    w = 16 + len(label) * 7.8
    x = NODES["laplus"]
    return g(start, end,
             f'<rect x="{x - w / 2}" y="{NY + 34}" width="{w}" height="20" rx="10" fill="{color}22" stroke="{color}"/>',
             text(x, NY + 48, label, size=11, fill=color, weight=700, anchor="middle", extra='letter-spacing="1"'),
             fade=0.2)


def halo(color, start, end):
    """laplus's node glows while it holds a request."""
    x = NODES["laplus"]
    return g(start, end,
             f'<rect x="{x - 107}" y="{NY - 30}" width="214" height="60" rx="15" fill="none" '
             f'stroke="{color}" stroke-width="2.5" filter="url(#glow)">'
             + track("stroke-opacity", [(start + i * 0.5, 1 if i % 2 == 0 else 0.35)
                                         for i in range(int((end - start) / 0.5) + 1)])
             + "</rect>", fade=0.2)


def packet(src, dst, start, end, color, r=6):
    """A request, or the value coming back, travelling along the path."""
    right = NODES[dst] > NODES[src]
    x0 = NODES[src] + (105 if right else -105)
    x1 = NODES[dst] + (-105 if right else 105)
    return (f'<circle cx="{x0}" cy="{NY}" r="{r}" fill="{color}" filter="url(#glow)" opacity="0">'
            + track("opacity", [(start - 0.01, 0), (start, 1), (end, 1), (end + 0.01, 0)], "discrete")
            + track("cx", [(start, x0), (end, x1)]) + "</circle>")


def trip(t0, held_until=None, color=AMBER, onward=GREEN):
    """agent → laplus (held while it asks) → 1Password → value back to the agent."""
    parts = [packet("agent", "laplus", t0, t0 + 0.5, color)]
    t = held_until or t0 + 0.5
    parts += [packet("laplus", "op", t, t + 0.4, onward),
              packet("op", "agent", t + 0.45, t + 1.05, PURPLE, r=5)]
    return parts, t + 1.05


# ------------------------------------------------------------ terminal
out.append(f'<rect x="{TX}" y="{TY}" width="{TW}" height="{TH}" rx="12" fill="#0d1117" stroke="#30363d"/>')
for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840")):
    out.append(f'<circle cx="{TX + 18 + i * 18}" cy="{TY + 17}" r="5.5" fill="{c}"/>')
out.append(text(TX + TW / 2, TY + 21, "Claude Code · Bash tool · ~/myapp", size=12, fill="#8b949e", anchor="middle"))
LINE = 21


def typed(row, s, start, dur, end, *, prompt=True):
    """A command typed out character by character."""
    y = TY + 52 + row * LINE
    x = TX + 18 + (16 if prompt else 0)
    cid = uid("c")
    defs.append(f'<clipPath id="{cid}"><rect x="{x}" y="{y - 15}" height="20" width="0">'
                + track("width", [(start, 0), (start + dur, len(s) * 7.9 + 4)]) + "</rect></clipPath>")
    parts = [text(TX + 18, y, "$", fill=GREEN, font=MONO, weight=700)] if prompt else []
    parts.append(f'<g clip-path="url(#{cid})">' + text(x, y, s, font=MONO) + "</g>")
    return g(start - 0.05, end, *parts, fade=0.05)


def line(row, s, start, end, fill):
    return g(start, end, text(TX + 18, TY + 52 + row * LINE, s, fill=fill, font=MONO), fade=0.15)


def cursor(row, start, end):
    """A blinking block cursor: the agent's call is blocked, waiting."""
    y = TY + 52 + row * LINE
    pts = [(start - 0.01, 0)] + [(start + i * 0.5, 1 - i % 2) for i in range(int((end - start) / 0.5) + 1)]
    pts.append((end + 0.01, 0))
    return (f'<rect x="{TX + 18}" y="{y - 12}" width="8" height="15" fill="#8b949e" opacity="0">'
            + track("opacity", pts, "discrete") + "</rect>")


# ------------------------------------------------------------ the Mac / the phone
def wallpaper(start, end, locked=False):
    parts = [f'<rect x="{PX}" y="{PY}" width="{PW}" height="{PH}" rx="12" fill="url(#wall)"/>']
    if locked:
        parts += [f'<rect x="{PX}" y="{PY}" width="{PW}" height="{PH}" rx="12" fill="#05070d" opacity="0.72"/>',
                  f'<rect x="{PX + 16}" y="{PY + 15}" width="11" height="9" rx="2" fill="#c9d1d9"/>',
                  f'<path d="M{PX + 18} {PY + 15} v-3 a3.5 3.5 0 0 1 7 0 v3" stroke="#c9d1d9" '
                  f'stroke-width="1.8" fill="none"/>',
                  text(PX + 34, PY + 24, "Mac locked: you stepped away", size=12.5, fill="#c9d1d9")]
    else:
        parts.append(text(PX + 16, PY + PH - 14, "your Mac", size=12, fill="#ffffffb0"))
    return g(start, end, *parts)


def touch_id(lines, start, ok_at, end):
    """macOS's Touch ID dialog: "laplus is trying to" + laplus's text."""
    x, w = PX + 36, PW - 72
    h = 120 + len(lines) * 20 + 76
    y = PY + (PH - h) / 2
    body = [
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="#f2f2f4" filter="url(#shadow)"/>',
        f'<rect x="{x + w / 2 - 22}" y="{y + 16}" width="44" height="44" rx="10" fill="url(#brand)"/>',
        text(x + w / 2, y + 45, "La+", size=16, fill="#fff", weight=800, anchor="middle"),
        text(x + 22, y + 86, "laplus is trying to", size=13.5, fill="#111", weight=700),
    ]
    for i, s in enumerate(lines):
        body.append(text(x + 22, y + 108 + i * 20, s, fill="#1d1d1f", weight=700 if i == 0 else 400))
    fy = y + 108 + len(lines) * 20 + 14
    rings = "".join(f'<circle cx="{x + 42}" cy="{fy}" r="{r}" fill="none" stroke="#ff375f" stroke-width="1.7" '
                    f'stroke-dasharray="{r * 2.4} 3.2"/>' for r in (5, 9, 13, 17))
    body.append(g(start, ok_at, rings, fade=0.15))
    body.append(g(ok_at, end,
                  f'<circle cx="{x + 42}" cy="{fy}" r="18" fill="{GREEN}"/>'
                  f'<path d="M{x + 33} {fy} l6 6 l11 -12" fill="none" stroke="#fff" stroke-width="3.2" '
                  f'stroke-linecap="round" stroke-linejoin="round"/>', fade=0.15))
    body.append(text(x + 72, fy + 4, "Touch ID to allow this", size=12, fill="#555"))
    by = y + h - 22
    body += [f'<rect x="{x + w - 186}" y="{by - 15}" width="98" height="23" rx="6" fill="#fff" stroke="#c8c8c8"/>',
             text(x + w - 137, by + 1, "Use Password…", size=11.5, fill="#111", anchor="middle"),
             f'<rect x="{x + w - 80}" y="{by - 15}" width="60" height="23" rx="6" fill="#fff" stroke="#c8c8c8"/>',
             text(x + w - 50, by + 1, "Cancel", size=11.5, fill="#111", anchor="middle")]
    return g(start, end, *body, up=16)


def toast(title, sub1, sub2, color, start, end):
    x, w, h = PX + 46, PW - 92, 112
    y = PY + (PH - h) / 2
    return g(start, end,
             f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="#fff" filter="url(#shadow)"/>',
             f'<circle cx="{x + w / 2}" cy="{y + 30}" r="14" fill="{color}"/>',
             f'<path d="M{x + w / 2 - 6} {y + 30} l4 4 l8 -9" fill="none" stroke="#fff" stroke-width="2.6" '
             f'stroke-linecap="round" stroke-linejoin="round"/>',
             text(x + w / 2, y + 66, title, size=16, fill="#111", weight=700, anchor="middle"),
             text(x + w / 2, y + 86, sub1, size=12, fill="#555", anchor="middle"),
             text(x + w / 2, y + 102, sub2, size=12, fill="#555", anchor="middle"), up=12)


def phone(start, tap_at, end):
    fw, fh = 196, 262
    fx, fy = PX + PW / 2 - fw / 2, PY + PH - fh + 6
    cy = fy + 52
    # the real one-line brief, wrapped
    lines = ["laplus wants to read", "Prod › AWS › secret-key", f"| session {SESSION}", "| reason: deploy"]
    body = [f'<rect x="{fx}" y="{fy}" width="{fw}" height="{fh + 30}" rx="30" fill="#0b0b0f" '
            f'stroke="#8b949e" stroke-width="2.5"/>',
            f'<rect x="{fx + fw / 2 - 32}" y="{fy + 12}" width="64" height="16" rx="8" fill="#000"/>',
            f'<rect x="{fx + 12}" y="{cy}" width="{fw - 24}" height="162" rx="16" fill="#26282e"/>',
            f'<rect x="{fx + 24}" y="{cy + 12}" width="18" height="18" rx="5" fill="url(#brand)"/>',
            text(fx + 33, cy + 26, "+", size=13, fill="#fff", weight=800, anchor="middle"),
            text(fx + 50, cy + 25, "laplus · now", size=11, fill="#8b949e")]
    for i, s in enumerate(lines):
        body.append(text(fx + 24, cy + 54 + i * 18, s, size=12, fill="#f0f6fc", weight=700 if i < 2 else 400))
    by = cy + 122
    body += [f'<rect x="{fx + 22}" y="{by}" width="72" height="28" rx="9" fill="#238636"/>',
             text(fx + 58, by + 19, "Approve", size=12.5, fill="#fff", weight=700, anchor="middle"),
             f'<rect x="{fx + fw - 94}" y="{by}" width="72" height="28" rx="9" fill="#da3633"/>',
             text(fx + fw - 58, by + 19, "Decline", size=12.5, fill="#fff", weight=700, anchor="middle"),
             f'<circle cx="{fx + 58}" cy="{by + 14}" r="4" fill="none" stroke="#fff" stroke-width="3" opacity="0">'
             + track("opacity", [(tap_at, 0), (tap_at + 0.05, 0.9), (tap_at + 0.7, 0)])
             + track("r", [(tap_at, 4), (tap_at + 0.7, 34)]) + "</circle>"]
    return f'<g clip-path="url(#panel)">{g(start, end, *body, up=60)}</g>'


# ------------------------------------------------------------ captions and progress
STEPS = ["Ask once", "Then no prompts", "Writes ask every time", "Away? Use your phone"]


def caption(s, start, end):
    return g(start, end, text(W / 2, CAP_Y, s, size=19, fill="#f0f6fc", weight=600, anchor="middle"), up=8)


def progress(bounds):
    seg = (W - 48 - 3 * 12) / 4
    parts = []
    for i, (label, (a, b)) in enumerate(zip(STEPS, bounds)):
        x = 24 + i * (seg + 12)
        parts.append(f'<rect x="{x}" y="{BAR_Y}" width="{seg}" height="5" rx="2.5" fill="#21262d"/>')
        parts.append(f'<rect x="{x}" y="{BAR_Y}" height="5" rx="2.5" fill="url(#brand)" width="0">'
                     + track("width", [(a, 0), (b, seg), (T - 0.4, seg), (T - 0.39, 0)]) + "</rect>")
        parts.append(f'<text x="{x}" y="{BAR_Y + 27}" font-family="{SANS}" font-size="13.5" font-weight="600" '
                     f'fill="#6e7681">{i + 1}  {escape(label)}'
                     + track("fill", [(a - 0.01, "#6e7681"), (a, "#f0f6fc"), (b, "#f0f6fc"), (b + 0.01, "#6e7681")],
                             "discrete") + "</text>")
    return "".join(parts)


# ------------------------------------------------------------ timeline
INTRO = 3.2
S1, S2, S3, S4, END = INTRO, 10.6, 14.6, 21.0, T - 0.3
VALUE = "ghp_••••••••••••••••••••••••••"

# 1: the first read asks
c = S1 + 0.3
out.append(wallpaper(0, S4))
out.append(typed(0, 'LAPLUS_REASON="tag the release" \\', c, 0.9, S3))
out.append(typed(1, "  op read op://Dev/GitHub/token", c + 0.9, 0.8, S3, prompt=False))
ask = c + 1.75
out.append(cursor(2, ask, ask + 4.0))
out.append(touch_id(["read from 1Password:", "• Dev › GitHub › token", f"Session: {SESSION}",
                     "Reason: tag the release"], ask + 0.5, ask + 2.6, ask + 3.2))
out.append(status("ASKING YOU", AMBER, ask + 0.5, ask + 3.0))
out.append(halo(AMBER, ask + 0.5, ask + 3.0))
p, landed = trip(ask, ask + 3.0)
out += p
out.append(status("ALLOWED", GREEN, ask + 3.0, S2))
out.append(line(2, VALUE, landed, S3, PURPLE))
out.append(caption("Your agent reads a secret. laplus asks you first: which item, which session, why.", S1, S2))

# 2: same session, same item
c = S2 + 0.3
out.append(typed(4, "op read op://Dev/GitHub/token", c, 0.8, S3))
p, landed = trip(c + 0.85, None, BLUE, BLUE)
out += p
out.append(status("ALREADY APPROVED", BLUE, c + 1.35, S3))
out.append(toast("No prompt", "Dev › GitHub › token stays approved", "for this agent session", BLUE, c + 1.35, S3))
out.append(line(5, VALUE, landed, S3, PURPLE))
out.append(caption("Same session, same item: approved once, no more prompts.", S2, S3))

# 3: a write
c = S3 + 0.3
out.append(typed(0, "op item edit GitHub --vault Dev \\", c, 0.9, S4))
out.append(typed(1, "  password=hunter2", c + 0.9, 0.5, S4, prompt=False))
ask = c + 1.5
out.append(cursor(2, ask, ask + 4.0))
out.append(touch_id(["change 1Password:", "• op item edit GitHub --vault Dev", "   password=***",
                     f"Session: {SESSION}"], ask + 0.5, ask + 2.6, ask + 3.2))
out.append(status("ASKING YOU", AMBER, ask + 0.5, ask + 3.0))
out.append(halo(AMBER, ask + 0.5, ask + 3.0))
p, landed = trip(ask, ask + 3.0)
out += p
out.append(status("ALLOWED", GREEN, ask + 3.0, S4))
for i, s in enumerate(("ID:     ••••••••••••••••••••••••••", "Title:  GitHub", "Vault:  Dev")):
    out.append(line(2 + i, s, landed, S4, "#8b949e"))
out.append(caption("Writes ask every time, and the new value never shows in the prompt.", S3, S4))

# 4: away from the Mac
c = S4 + 0.5
out.append(wallpaper(S4, END, locked=True))
out.append(typed(0, "LAPLUS_REASON=deploy \\", c, 0.6, END))
out.append(typed(1, "  op read op://Prod/AWS/secret-key", c + 0.6, 0.8, END, prompt=False))
ask = c + 1.5
tap = ask + 2.6
out.append(cursor(2, ask, tap + 1.4))
out.append(phone(ask + 0.5, tap, END))
out.append(status("ASKING YOUR PHONE", AMBER, ask + 0.5, tap + 0.3))
out.append(halo(AMBER, ask + 0.5, tap + 0.3))
p, landed = trip(ask, tap + 0.3)
out += p
out.append(status("ALLOWED", GREEN, tap + 0.3, END))
out.append(line(2, "••••••••••••••••••••••••••••••••••••••••", landed, END, PURPLE))
out.append(caption("Away from your Mac? The request comes to your phone.", S4, END))

out.append(progress([(S1, S2), (S2, S3), (S3, S4), (S4, T - 0.4)]))

# the title card, over everything
out.append(f'<g>{window(0, INTRO, 0.5)}'
           f'<rect width="{W}" height="{H}" rx="16" fill="url(#intro)"/>'
           + text(W / 2, 240, "laplus", size=80, fill="url(#brand)", weight=800, anchor="middle",
                  extra='letter-spacing="-2"')
           + text(W / 2, 294, "Your coding agent asks before it touches your 1Password.", size=23,
                  fill="#e6edf3", weight=500, anchor="middle")
           + text(W / 2, 328, "Touch ID at your Mac · a tap on your phone when you are away", size=15,
                  fill="#8b949e", anchor="middle")
           + "</g>")

svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-label="laplus demo: an agent's first read of a 1Password item asks for Touch ID; a repeat read in the same session does not; writes ask every time with values masked; away from the Mac the request goes to the phone">
<defs>
<linearGradient id="brand" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#58a6ff"/><stop offset="1" stop-color="#bc8cff"/></linearGradient>
<linearGradient id="wall" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#1f3b8f"/><stop offset="0.55" stop-color="#5b2a9b"/><stop offset="1" stop-color="#b03a7a"/></linearGradient>
<radialGradient id="intro" cx="0.5" cy="0.45" r="0.75"><stop offset="0" stop-color="#1c2541"/><stop offset="1" stop-color="#090c12"/></radialGradient>
<radialGradient id="bg" cx="0.5" cy="0" r="1"><stop offset="0" stop-color="#161d2e"/><stop offset="1" stop-color="#0a0d13"/></radialGradient>
<filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
<filter id="shadow" x="-20%" y="-20%" width="140%" height="150%"><feDropShadow dx="0" dy="8" stdDeviation="10" flood-color="#000" flood-opacity="0.45"/></filter>
<clipPath id="panel"><rect x="{PX}" y="{PY}" width="{PW}" height="{PH}" rx="12"/></clipPath>
{''.join(defs)}
</defs>
<rect width="{W}" height="{H}" rx="16" fill="url(#bg)"/>
{''.join(out)}
</svg>
"""
Path(__file__).with_name("demo.svg").write_text(svg)
print(f"wrote demo.svg ({len(svg)} bytes)")
