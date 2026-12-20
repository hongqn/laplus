#!/usr/bin/env python3
"""Generate docs/demo/demo.svg, the README's animated demo (SMIL, no script).

The prompts' words are laplus's real ones (crates/laplus-core/src/gate/snapshots/);
the layout and colours are the demo's (macOS and psycommux show plain text).
Items, sessions and values are made up.
Run: python3 docs/demo/make_demo.py
"""

from base64 import b64encode
from html import escape
from pathlib import Path

ICON_DATA_URI = (
    "data:image/png;base64,"
    + b64encode((Path(__file__).resolve().parents[2] / "crates/laplus/web/icon.png").read_bytes()).decode("ascii")
)

T = 36.9  # loop, seconds
W, H = 960, 560
MONO = "ui-monospace, 'SF Mono', Menlo, Consolas, monospace"
SANS = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, Helvetica, Arial, sans-serif"

AMBER, GREEN, BLUE, PURPLE, RED = "#f5a524", "#3fb950", "#58a6ff", "#d2a8ff", "#f85149"
SESSION = "macstudio · myapp · 3f9a2c1e"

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


def laplus_icon(x, y, size, rx):
    cid = uid("ic")
    defs.append(f'<clipPath id="{cid}"><rect x="{x}" y="{y}" width="{size}" height="{size}" rx="{rx}"/></clipPath>')
    s = size / 180
    return (f'<g clip-path="url(#{cid})">'
            f'<use href="#laplus-icon" transform="translate({x} {y}) scale({s:.6f})"/></g>')


def icon_shield(x, y):
    return laplus_icon(x - 15, y - 15, 30, 7)


def icon_key(x, y):
    return (f'<circle cx="{x - 4}" cy="{y}" r="7" fill="none" stroke="{BLUE}" stroke-width="3"/>'
            f'<path d="M{x + 3} {y} h12 m-4 0 v5 m-4 -5 v4" stroke="{BLUE}" stroke-width="3" '
            f'fill="none" stroke-linecap="round"/>')


for a, b in (("agent", "laplus"), ("laplus", "op")):
    out.append(f'<line x1="{NODES[a] + 105}" y1="{NY}" x2="{NODES[b] - 105}" y2="{NY}" stroke="#30363d" '
               f'stroke-width="2" stroke-dasharray="4 5"/>')
out.append(text((NODES["agent"] + NODES["laplus"]) / 2, NY - 10, "SSH / Rex", size=10.5, fill="#8b949e",
                font=MONO, anchor="middle"))
out.append(node("agent", "Coding Agent", "macstudio · no 1Password", icon_term))
out.append(node("laplus", "laplus", "on your MacBook", icon_shield))
out.append(node("op", "1Password", "stays on MacBook", icon_key))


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
out.append(text(TX + TW / 2, TY + 21, "macstudio (remote · no 1Password) · ~/myapp", size=12, fill="#8b949e",
                anchor="middle"))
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
def wallpaper(start, end, away=False):
    parts = [f'<rect x="{PX}" y="{PY}" width="{PW}" height="{PH}" rx="12" fill="url(#wall)"/>']
    if away:
        parts += [f'<rect x="{PX}" y="{PY}" width="{PW}" height="{PH}" rx="12" fill="#05070d" opacity="0.72"/>',
                  text(PX + 16, PY + 26, "Your MacBook · away", size=12.5, fill="#c9d1d9")]
    else:
        parts.append(text(PX + 16, PY + PH - 14, "your MacBook · Touch ID", size=12, fill="#ffffffb0"))
    return g(start, end, *parts)


def touch_id(what, why, items, session, start, ok_at, end):
    """macOS's Touch ID dialog: "laplus is trying to" + laplus's text, in
    blocks: what, the items, then why and the session."""
    x, w = PX + 26, PW - 52
    h = 88 + len(items) * 21 + 96
    y = PY + (PH - h) / 2
    body = [
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="#f2f2f4" filter="url(#shadow)"/>',
        laplus_icon(x + 18, y + 16, 34, 8),
        text(x + 64, y + 29, "laplus is trying to", size=12, fill="#6e6e73"),
        text(x + 64, y + 47, what, size=15, fill="#111", weight=800),
        f'<rect x="{x + 14}" y="{y + 60}" width="{w - 28}" height="{len(items) * 21 + 10}" rx="8" '
        f'fill="#e3e8f0"/>',
    ]
    for i, s in enumerate(items):
        body.append(text(x + 24, y + 80 + i * 21, s, size=13, fill="#111", weight=600, font=MONO))
    my = y + 80 + len(items) * 21 + 18
    body.append(text(x + 18, my, f"Why: {why}", size=14, fill="#a05a00", weight=700))
    body.append(text(x + 18, my + 20, f"Session: {session}", size=12, fill="#6e6e73"))
    fy = y + h - 26
    rings = "".join(f'<circle cx="{x + 34}" cy="{fy}" r="{r}" fill="none" stroke="#ff375f" stroke-width="1.6" '
                    f'stroke-dasharray="{r * 2.4} 3.2"/>' for r in (4, 8, 12, 16))
    body.append(g(start, ok_at, rings, fade=0.15))
    body.append(g(ok_at, end,
                  f'<circle cx="{x + 34}" cy="{fy}" r="16" fill="{GREEN}"/>'
                  f'<path d="M{x + 26} {fy} l5 5 l10 -11" fill="none" stroke="#fff" stroke-width="3" '
                  f'stroke-linecap="round" stroke-linejoin="round"/>', fade=0.15))
    body.append(text(x + 58, fy + 4, "Touch ID", size=12, fill="#555"))
    body += [f'<rect x="{x + w - 186}" y="{fy - 12}" width="98" height="23" rx="6" fill="#fff" stroke="#c8c8c8"/>',
             text(x + w - 137, fy + 4, "Use Password…", size=11.5, fill="#111", anchor="middle"),
             f'<rect x="{x + w - 80}" y="{fy - 12}" width="62" height="23" rx="6" fill="#fff" stroke="#c8c8c8"/>',
             text(x + w - 49, fy + 4, "Cancel", size=11.5, fill="#111", anchor="middle")]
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
    """psycommux's approval sheet, in the layers laplus sends: headline,
    items, reason, details (adapters/psycommux.sh)."""
    fw, fh = 206, 268
    fx, fy = PX + PW / 2 - fw / 2, PY + PH - fh + 4
    cx, cy, cw = fx + 12, fy + 40, fw - 24
    body = [f'<rect x="{fx}" y="{fy}" width="{fw}" height="{fh + 30}" rx="30" fill="#0b0b0f" '
            f'stroke="#8b949e" stroke-width="2.5"/>',
            f'<rect x="{fx + fw / 2 - 30}" y="{fy + 11}" width="60" height="15" rx="7.5" fill="#000"/>',
            f'<rect x="{cx}" y="{cy}" width="{cw}" height="206" rx="16" fill="#1f2228" stroke="#30363d"/>',
            laplus_icon(cx + cw - 34, cy + 10, 24, 6),
            text(cx + 14, cy + 21, "APPROVAL REQUESTED", size=9.5, fill=AMBER, weight=700,
                 extra='letter-spacing="0.6"'),
            text(cx + 14, cy + 45, "laplus: read", size=16, fill="#f0f6fc", weight=800),
            f'<rect x="{cx + 10}" y="{cy + 54}" width="{cw - 20}" height="26" rx="7" fill="#2d333b"/>',
            text(cx + 18, cy + 72, "Prod › AWS › secret-key", size=11, fill="#f0f6fc", weight=700, font=MONO),
            text(cx + 14, cy + 99, "REASON", size=9, fill="#8b949e", weight=700, extra='letter-spacing="0.6"'),
            text(cx + 14, cy + 117, "deploy", size=15, fill=AMBER, weight=700),
            text(cx + 14, cy + 138, "macstudio · myapp", size=11, fill="#8b949e")]
    by = cy + 158
    body += [f'<rect x="{cx + 10}" y="{by}" width="{cw / 2 - 15}" height="32" rx="10" fill="#da3633"/>',
             text(cx + 10 + (cw / 2 - 15) / 2, by + 21, "Decline", size=13, fill="#fff", weight=700, anchor="middle"),
             f'<rect x="{cx + cw / 2 + 5}" y="{by}" width="{cw / 2 - 15}" height="32" rx="10" fill="#238636"/>',
             text(cx + cw * 0.75 - 5, by + 21, "Face ID", size=12.5, fill="#fff", weight=700, anchor="middle"),
             f'<circle cx="{cx + cw * 0.75 - 5}" cy="{by + 16}" r="4" fill="none" stroke="#fff" stroke-width="3" '
             f'opacity="0">'
             + track("opacity", [(tap_at, 0), (tap_at + 0.05, 0.9), (tap_at + 0.7, 0)])
             + track("r", [(tap_at, 4), (tap_at + 0.7, 34)]) + "</circle>"]
    return f'<g clip-path="url(#panel)">{g(start, end, *body, up=60)}</g>'


# ------------------------------------------------------------ captions and progress
STEPS = ["Away: agent stuck", "Phone: Face ID", "Remote → Touch ID", "Once per item", "Writes always ask"]


def caption(s, start, end, with_laplus=True):
    mode, color = ("WITH LAPLUS", GREEN) if with_laplus else ("WITHOUT LAPLUS", RED)
    return g(start, end,
             f'<text x="{W / 2}" y="{CAP_Y}" font-family="{SANS}" text-anchor="middle" xml:space="preserve">'
             f'<tspan font-size="14" font-weight="800" fill="{color}" letter-spacing="1.5">{mode}</tspan>'
             f'<tspan font-size="19" font-weight="600" fill="#f0f6fc">   {escape(s)}</tspan></text>', up=8)


def progress(bounds):
    n = len(STEPS)
    seg = (W - 48 - (n - 1) * 12) / n
    parts = []
    for i, (label, (a, b)) in enumerate(zip(STEPS, bounds)):
        x = 24 + i * (seg + 12)
        fill = RED if i == 0 else "url(#brand)"
        parts.append(f'<rect x="{x}" y="{BAR_Y}" width="{seg}" height="5" rx="2.5" fill="#21262d"/>')
        parts.append(f'<rect x="{x}" y="{BAR_Y}" height="5" rx="2.5" fill="{fill}" width="0">'
                     + track("width", [(a, 0), (b, seg), (T - 0.4, seg), (T - 0.39, 0)]) + "</rect>")
        parts.append(f'<text x="{x}" y="{BAR_Y + 27}" font-family="{SANS}" font-size="13.5" font-weight="600" '
                     f'fill="#6e7681">{escape(label)}'
                     + track("fill", [(a - 0.01, "#6e7681"), (a, "#f0f6fc"), (b, "#f0f6fc"), (b + 0.01, "#6e7681")],
                             "discrete") + "</text>")
    return "".join(parts)


def op_prompt(start, end):
    """1Password's own dialog, on a Mac nobody is at. It names the app, never the item."""
    x, w, h = PX + 56, PW - 112, 150
    y = PY + 58
    rings = "".join(f'<circle cx="{x + w / 2}" cy="{y + 122}" r="{r}" fill="none" stroke="#ff375f" '
                    f'stroke-width="1.6" stroke-dasharray="{r * 2.4} 3"/>' for r in (4, 8, 12, 16))
    return g(start, end,
             f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="#f2f2f4" stroke="#c8c8c8" '
             f'filter="url(#shadow)"/>',
             f'<circle cx="{x + w / 2}" cy="{y + 32}" r="17" fill="#6e7681"/>',
             f'<circle cx="{x + w / 2}" cy="{y + 28}" r="5" fill="none" stroke="#fff" stroke-width="2.5"/>',
             f'<path d="M{x + w / 2} {y + 33} v9" stroke="#fff" stroke-width="2.5" stroke-linecap="round"/>',
             text(x + w / 2, y + 72, "claude wants to use 1Password CLI", size=13, fill="#111", weight=700,
                  anchor="middle"),
             text(x + w / 2, y + 91, "Account: my.1password.com", size=12, fill="#555", anchor="middle"),
             rings,
             text(PX + PW / 2, y + h + 34, "Nobody is here to answer it.", size=14, fill="#ffb3ad", weight=600,
                  anchor="middle"),
             up=14)


# ------------------------------------------------------------ timeline
INTRO = 3.2
A = INTRO        # without laplus, away
P = A + 7.4      # with laplus, away: the phone
S1 = P + 7.6     # at the Mac: Touch ID
S2 = S1 + 7.0    # same item again
S3 = S2 + 4.0    # a write
END = T - 0.3
assert S3 + 7.4 <= END, (S3, END)
VALUE = "ghp_••••••••••••••••••••••••••"
KEY = "••••••••••••••••••••••••••••••••••••••••"

out.append(wallpaper(0, S1, away=True))
out.append(wallpaper(S1, T))

# A: without laplus, away from the Mac
out.append(g(A, P, f'<rect x="{NODES["laplus"] - 106}" y="{NY - 29}" width="212" height="58" rx="14" '
                   f'fill="#0a0d13" opacity="0.82"/>'))
out.append(status("NOT INSTALLED", RED, A, P))
c = A + 0.4
out.append(typed(0, "op read op://Prod/AWS/secret-key", c, 0.8, P))
out.append(packet("agent", "op", c + 0.9, c + 1.4, RED))
out.append(op_prompt(c + 1.4, P - 0.1))
out.append(cursor(1, c + 1.4, c + 2.0))
for i, clock in enumerate(("0:30", "1:00", "1:30", "2:00")):
    out.append(line(1, f"waiting for 1Password… {clock}", c + 2.0 + i * 0.7, c + 2.7 + i * 0.7, "#8b949e"))
out.append(line(1, "Error: Command timed out after 2m 0s", c + 4.8, P, RED))
out.append(line(3, "● The AWS key needs your approval in", c + 5.5, P, "#e6edf3"))
out.append(line(4, "  1Password. Stopping until you're back.", c + 5.5, P, "#e6edf3"))
out.append(caption("You step away; the agent waits on a prompt nobody sees.", A, P, with_laplus=False))

# P: with laplus, away from the Mac: the phone
c = P + 0.4
out.append(typed(0, "LAPLUS_REASON=deploy \\", c, 0.6, S1))
out.append(typed(1, "  op read op://Prod/AWS/secret-key", c + 0.6, 0.8, S1, prompt=False))
ask = c + 1.5
tap = ask + 2.6
out.append(cursor(2, ask, tap + 1.4))
out.append(phone(ask + 0.5, tap, S1 - 0.1))
out.append(status("ASKING YOUR PHONE", AMBER, ask + 0.5, tap + 0.3))
out.append(halo(AMBER, ask + 0.5, tap + 0.3))
p, landed = trip(ask, tap + 0.3)
out += p
out.append(status("ALLOWED", GREEN, tap + 0.3, S1))
out.append(line(2, KEY, landed, S1, PURPLE))
out.append(line(4, "● Got it. Deploying to prod…", landed + 0.4, S1, GREEN))
out.append(caption("Away? Approve with Face ID on your phone — the remote agent goes on.", P, S1))

# S1: at the Mac, the first read asks with Touch ID
c = S1 + 0.3
out.append(typed(0, 'LAPLUS_REASON="tag the release" \\', c, 0.9, S3))
out.append(typed(1, "  op read op://Dev/GitHub/token", c + 0.9, 0.8, S3, prompt=False))
ask = c + 1.75
out.append(cursor(2, ask, ask + 4.0))
out.append(touch_id("read 1 item from 1Password:", "tag the release", ["Dev › GitHub › token"], SESSION,
                   ask + 0.5, ask + 2.6, ask + 3.2))
out.append(status("ASKING YOU", AMBER, ask + 0.5, ask + 3.0))
out.append(halo(AMBER, ask + 0.5, ask + 3.0))
p, landed = trip(ask, ask + 3.0)
out += p
out.append(status("ALLOWED", GREEN, ask + 3.0, S2))
out.append(line(2, VALUE, landed, S3, PURPLE))
out.append(caption("Remote Mac runs the agent; Touch ID pops up on your MacBook.", S1, S2))

# S2: same session, same item
c = S2 + 0.3
out.append(typed(4, "op read op://Dev/GitHub/token", c, 0.8, S3))
p, landed = trip(c + 0.85, None, BLUE, BLUE)
out += p
out.append(status("ALREADY APPROVED", BLUE, c + 1.35, S3))
out.append(toast("No prompt", "Dev › GitHub › token stays approved", "for this agent session", BLUE, c + 1.35, S3))
out.append(line(5, VALUE, landed, S3, PURPLE))
out.append(caption("Same session, same item: no more prompts.", S2, S3))

# S3: a write
c = S3 + 0.3
out.append(typed(0, 'LAPLUS_REASON="rotate the token" \\', c, 0.8, END))
out.append(typed(1, "  op item edit GitHub --vault Dev \\", c + 0.8, 0.8, END, prompt=False))
out.append(typed(2, "  password=hunter2", c + 1.6, 0.4, END, prompt=False))
ask = c + 2.1
out.append(cursor(3, ask, ask + 4.0))
out.append(touch_id("change 1Password:", "rotate the token",
                   ["op item edit GitHub --vault Dev", "  password=***"], SESSION,
                   ask + 0.5, ask + 2.6, ask + 3.2))
out.append(status("ASKING YOU", AMBER, ask + 0.5, ask + 3.0))
out.append(halo(AMBER, ask + 0.5, ask + 3.0))
p, landed = trip(ask, ask + 3.0)
out += p
out.append(status("ALLOWED", GREEN, ask + 3.0, END))
for i, row in enumerate(("ID:     ••••••••••••••••••••••••••", "Title:  GitHub", "Vault:  Dev")):
    out.append(line(3 + i, row, landed, END, "#8b949e"))
out.append(caption("Writes ask every time, with the value masked.", S3, END))

out.append(progress([(A, P), (P, S1), (S1, S2), (S2, S3), (S3, T - 0.4)]))

# the title card, over everything
out.append(f'<g>{window(0, INTRO, 0.5)}'
           f'<rect width="{W}" height="{H}" rx="16" fill="url(#intro)"/>'
           + laplus_icon(W / 2 - 42, 112, 84, 20)
           + text(W / 2, 268, "laplus", size=72, fill="url(#brand)", weight=800, anchor="middle",
                  extra='letter-spacing="-2"')
           + text(W / 2, 322, "Approve local & remote agents' 1Password access.", size=23,
                  fill="#e6edf3", weight=500, anchor="middle")
           + text(W / 2, 358, "Touch ID on your MacBook · Face ID on your phone · zero 1Password on remote hosts",
                  size=15, fill="#8b949e", anchor="middle")
           + "</g>")

svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-label="laplus demo: without laplus, an agent that needs a 1Password secret while you are away waits on a prompt nobody sees; with laplus the request comes to your phone; at the Mac, Touch ID once per item and session; writes ask every time">
<defs>
<linearGradient id="brand" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#58a6ff"/><stop offset="1" stop-color="#bc8cff"/></linearGradient>
<linearGradient id="wall" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#1f3b8f"/><stop offset="0.55" stop-color="#5b2a9b"/><stop offset="1" stop-color="#b03a7a"/></linearGradient>
<radialGradient id="intro" cx="0.5" cy="0.45" r="0.75"><stop offset="0" stop-color="#1c2541"/><stop offset="1" stop-color="#090c12"/></radialGradient>
<radialGradient id="bg" cx="0.5" cy="0" r="1"><stop offset="0" stop-color="#161d2e"/><stop offset="1" stop-color="#0a0d13"/></radialGradient>
<filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="3" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
<filter id="shadow" x="-20%" y="-20%" width="140%" height="150%"><feDropShadow dx="0" dy="8" stdDeviation="10" flood-color="#000" flood-opacity="0.45"/></filter>
<clipPath id="panel"><rect x="{PX}" y="{PY}" width="{PW}" height="{PH}" rx="12"/></clipPath>
<image id="laplus-icon" href="{ICON_DATA_URI}" width="180" height="180" preserveAspectRatio="xMidYMid slice"/>
{''.join(defs)}
</defs>
<rect width="{W}" height="{H}" rx="16" fill="url(#bg)"/>
{''.join(out)}
</svg>
"""
Path(__file__).with_name("demo.svg").write_text(svg)
print(f"wrote demo.svg ({len(svg)} bytes)")
