#!/usr/bin/env python3
"""Renders the LEZ guide's sequence diagrams from `diagrams/sequences.py`.

Usage: `python3 docs/ci/render_sequences.py <book-dir> [--out DIR]`. Writes to
`<book-dir>/src/diagrams` unless `--out` says otherwise, which is how CI regenerates into a
scratch directory and diffs against what is committed.

Each diagram becomes two things. A standalone SVG, which is what GitHub and readers without
JavaScript see: every scenario stacked, every message drawn. And an entry in
`sequences-data.js`, which `diagrams/sequence.js` reads in the built book to replace that SVG
with the interactive version.

Layout: actors are columns with a lifeline each, messages are rows in order, and a phase
heading starts a new group of rows. Arrow styles follow the legend this script also writes.
"""

import argparse
import importlib.util
import json
import os
import re
import sys
from html import escape

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))

KINDS = {
    # kind: (legend text, colour role, stroke dash, drawn as a box on one lifeline)
    "public": ("signed public transaction", "pub", "", False),
    "private": ("private transaction (proof)", "priv", "6,4", False),
    "call": ("call inside a transaction", "fg", "", False),
    "async": ("AsyncMessage", "fg", "6,4", False),
    "store": ("stored in the clear", "pub", "2,3", False),
    "sealed": ("stored sealed", "priv", "2,3", False),
    "refused": ("refused", "bad", "", False),
    "local": ("off chain, on one machine", "muted", "", True),
    "exec": ("state change", "fg", "", True),
}
SELF_KINDS = {k for k, v in KINDS.items() if v[3]}
MAX_LABEL = 34
MAX_SUB = 26  # 10px text in a 150px column
MAX_NAME = 22

LANE_W = 150
MARGIN = 12
HEAD_H = 44
ROW_H = 34
PHASE_H = 28
SCEN_H = 30
CHAR_W = 6.7  # 11px monospace, generous

STYLE = """
.t{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.m{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px}
svg{--fg:#1d2330;--muted:#5d6676;--line:#c9cfd8;--bg:#ffffff;--sunken:#eef1f5;--pub:#c47410;--priv:#3b74c4;--bad:#b4413a}
@media (prefers-color-scheme:dark){svg{--fg:#e6e9ef;--muted:#9aa3b2;--line:#3d4552;--bg:#0d1117;--sunken:#1f2630;--pub:#e3a04a;--priv:#78a6e8;--bad:#e67f77}}
.fg{fill:var(--fg)}.muted{fill:var(--muted)}.pub{fill:var(--pub)}.priv{fill:var(--priv)}.bad{fill:var(--bad)}
.s-fg{stroke:var(--fg)}.s-muted{stroke:var(--muted)}.s-pub{stroke:var(--pub)}.s-priv{stroke:var(--priv)}.s-bad{stroke:var(--bad)}
.bg{fill:var(--bg)}.sunken{fill:var(--sunken)}.life{stroke:var(--line);stroke-dasharray:3,4}
"""


def load(book):
    path = os.path.join(book, "diagrams", "sequences.py")
    if not os.path.isfile(path):
        sys.exit(f"no specs at {path}")
    spec = importlib.util.spec_from_file_location("sequences", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.DIAGRAMS


SAFE_ID = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
ROW_KEYS = {"from", "to", "kind", "label", "what", "sees", "phase", "src", "fx"}


def fail(message):
    sys.exit(f"render_sequences: {message}")


def check(diagrams, book):
    """Fails on anything the renderer or the reader would trip over."""
    seen = set()
    cited = set()
    for root, _, files in os.walk(os.path.join(book, "src")):
        for name in files:
            if name.endswith(".md"):
                with open(os.path.join(root, name), encoding="utf-8") as f:
                    cited |= set(re.findall(r"\]\(\.\./diagrams/([\w-]+)\.svg\)", f.read()))
    for d in diagrams:
        did = d["id"]
        if not SAFE_ID.match(did) or did == "legend":
            fail(f"{did!r} is not a usable diagram id")
        if did in seen:
            fail(f"duplicate diagram id {did}")
        if did not in cited:
            fail(f"{did}: no chapter shows this diagram")
        seen.add(did)
        if not d.get("title") or not d.get("scenarios"):
            fail(f"{did}: needs a title and scenarios")
        actors, track = d["actors"], d.get("track", {})
        for a, (name, sub) in actors.items():
            if len(name) > MAX_NAME or len(sub) > MAX_SUB:
                fail(f"{did}: actor {a} name or subtitle too long")
        for a, t in track.items():
            if a not in actors or not isinstance(t.get("start"), int) or "{}" not in t.get("fmt", "{}"):
                fail(f"{did}: bad track entry for {a}")
        names = [s["name"] for s in d["scenarios"]]
        if len(set(names)) != len(names):
            fail(f"{did}: two scenarios share a name")
        for s in d["scenarios"]:
            where = f"{did} / {s['name']}"
            used = s["actors"]
            if not set(used) <= set(actors):
                fail(f"{where}: unknown actor in {used}")
            if not set(s.get("private", [])) | set(s.get("public", [])) <= set(used):
                fail(f"{where}: private or public names an actor the scenario does not use")
            if not s["rows"]:
                fail(f"{where}: no messages")
            for i, m in enumerate(s["rows"], 1):
                at = f"{where} #{i}"
                if set(m) - ROW_KEYS:
                    fail(f"{at}: unknown keys {set(m) - ROW_KEYS}")
                if m["from"] not in used or m["to"] not in used:
                    fail(f"{at}: actor not in this scenario")
                if m["kind"] not in KINDS:
                    fail(f"{at}: unknown kind {m['kind']!r}")
                if (m["from"] == m["to"]) != (m["kind"] in SELF_KINDS):
                    fail(f"{at}: {m['kind']} {'must' if m['kind'] in SELF_KINDS else 'must not'} stay on one actor")
                if not 0 < len(m["label"]) <= MAX_LABEL:
                    fail(f"{at}: label empty or too long: {m['label']!r}")
                if not m.get("what"):
                    fail(f"{at}: missing what")
                if "sees" not in m or m["sees"] == "":
                    fail(f"{at}: say what an observer sees, or None")
                fx = m.get("fx", {})
                if not set(fx) <= set(track) or not all(isinstance(v, int) for v in fx.values()):
                    fail(f"{at}: fx must change tracked actors by whole numbers")
                if m.get("src") and not os.path.exists(os.path.join(REPO, m["src"])):
                    fail(f"{at}: src does not exist: {m['src']}")


CODE = re.compile(r"`([^`]+)`")


def rich(s):
    """Escapes text and turns backticks into code spans, for the detail panel."""
    return None if s is None else CODE.sub(r"<code>\1</code>", escape(s))


def plain(s):
    return s.replace("`", "")


def data_entry(d):
    return {
        "title": d["title"],
        "subtitle": d.get("subtitle", ""),
        "actors": {k: list(v) for k, v in d["actors"].items()},
        "track": d.get("track", {}),
        "scenarios": [
            {
                "name": s["name"],
                "actors": s["actors"],
                "private": s.get("private", []),
                "public": s.get("public", []),
                "rows": [
                    {k: v for k, v in {
                        "from": m["from"], "to": m["to"], "kind": m["kind"], "label": m["label"],
                        "phase": m.get("phase"), "what": rich(m["what"]), "sees": rich(m["sees"]),
                        "src": m.get("src"), "fx": m.get("fx"),
                    }.items() if v is not None}
                    for m in s["rows"]
                ],
            }
            for s in d["scenarios"]
        ],
    }


def text(x, y, s, cls="fg t", size=12, weight="normal", anchor="middle", italic=False):
    extra = ' font-style="italic"' if italic else ""
    return (f'<text x="{x:.1f}" y="{y:.1f}" class="{cls}" font-size="{size}" font-weight="{weight}" '
            f'text-anchor="{anchor}"{extra}>{escape(s)}</text>')


def scenario_svg(d, s, top, width):
    """Draws one scenario from `top`; returns its elements and its height."""
    used = s["actors"]
    n = len(used)
    lane_w = (width - 2 * MARGIN) / n
    cx = {a: MARGIN + lane_w * (i + 0.5) for i, a in enumerate(used)}
    priv, pub = set(s.get("private", [])), set(s.get("public", []))
    out = []
    y = top
    if len(d["scenarios"]) > 1:
        out.append(text(MARGIN, y + 18, s["name"], size=13, weight="bold", anchor="start"))
        y += SCEN_H
    tagged = bool(priv or pub)
    for a in used:
        name, sub = d["actors"][a]
        cls = "priv t" if a in priv else "pub t" if a in pub else "fg t"
        out.append(text(cx[a], y + 14, name, cls=cls, size=12, weight="bold"))
        if a in priv or a in pub:
            out.append(text(cx[a], y + 28, "private" if a in priv else "public", cls=cls, size=10))
        out.append(text(cx[a], y + (42 if tagged else 30), sub, cls="muted t", size=10))
    y += HEAD_H + (12 if tagged else 0)
    life_top = y
    body = []
    phase = None
    for m in s["rows"]:
        if m.get("phase") and m["phase"] != phase:
            phase = m["phase"]
            w = len(phase) * 7 + 16
            body.append(f'<rect x="{MARGIN}" y="{y + 8}" width="{w}" height="18" rx="4" class="sunken"/>')
            body.append(text(MARGIN + 8, y + 21, phase.upper(), cls="muted t", size=10, weight="bold", anchor="start"))
            y += PHASE_H
        _, role, dash, is_self = KINDS[m["kind"]]
        label = plain(m["label"])
        lw = len(label) * CHAR_W + 14
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        if is_self:
            x = min(max(cx[m["from"]], MARGIN + lw / 2), width - MARGIN - lw / 2)
            body.append(f'<rect x="{x - lw / 2:.1f}" y="{y + 6}" width="{lw:.1f}" height="22" rx="6" '
                        f'class="bg s-{role}" stroke-width="1.5"{dash_attr}/>')
            body.append(text(x, y + 21, label, cls=f"{role} m"))
        else:
            a, b = cx[m["from"]], cx[m["to"]]
            yl = y + 25
            tip = b - 8 if b > a else b + 8
            body.append(f'<line x1="{a:.1f}" y1="{yl}" x2="{tip:.1f}" y2="{yl}" class="s-{role}" '
                        f'stroke-width="2"{dash_attr}/>')
            body.append(f'<polygon points="{b:.1f},{yl} {tip:.1f},{yl - 5} {tip:.1f},{yl + 5}" class="{role}"/>')
            mid = min(max((a + b) / 2, MARGIN + lw / 2), width - MARGIN - lw / 2)
            body.append(f'<rect x="{mid - lw / 2:.1f}" y="{y + 5}" width="{lw:.1f}" height="15" rx="3" class="bg"/>')
            body.append(text(mid, y + 16, label, cls=f"{role} m"))
        y += ROW_H
    y += 6
    for a in used:
        out.append(f'<line x1="{cx[a]:.1f}" y1="{life_top}" x2="{cx[a]:.1f}" y2="{y}" class="life"/>')
    out.extend(body)
    return out, y - top


def render_svg(d):
    width = MARGIN * 2 + LANE_W * max(len(s["actors"]) for s in d["scenarios"])
    out = [text(MARGIN, 22, d["title"], size=15, weight="bold", anchor="start")]
    y = 30
    if d.get("subtitle"):
        out.append(text(MARGIN, 42, d["subtitle"], cls="muted t", size=12, anchor="start"))
        y = 52
    for i, s in enumerate(d["scenarios"]):
        elements, h = scenario_svg(d, s, y + (0 if i == 0 else 14), width)
        out.extend(elements)
        y += h + (0 if i == 0 else 14)
    height = y + MARGIN
    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" '
        f'height="{height}" role="img" aria-label="{escape(d["title"])}">',
        f"<title>{escape(d['title'])}</title>",
        f"<style>{STYLE}</style>",
        f'<rect width="{width}" height="{height}" class="bg"/>',
        *out,
        "</svg>",
    ]) + "\n"


def render_legend():
    items = [(k, v) for k, v in KINDS.items()]
    per_row, col_w, row_h = 3, 250, 26
    rows = -(-len(items) // per_row)
    width, height = MARGIN * 2 + per_row * col_w, MARGIN * 2 + rows * row_h
    out = []
    for i, (kind, (desc, role, dash, is_self)) in enumerate(items):
        x = MARGIN + (i % per_row) * col_w
        y = MARGIN + (i // per_row) * row_h + 13
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        if is_self:
            out.append(f'<rect x="{x}" y="{y - 9}" width="36" height="18" rx="5" class="bg s-{role}" '
                       f'stroke-width="1.5"/>')
        else:
            out.append(f'<line x1="{x}" y1="{y}" x2="{x + 30}" y2="{y}" class="s-{role}" stroke-width="2"{dash_attr}/>')
            out.append(f'<polygon points="{x + 38},{y} {x + 30},{y - 5} {x + 30},{y + 5}" class="{role}"/>')
        out.append(text(x + 48, y + 4, desc, size=12, anchor="start"))
    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" '
        f'height="{height}" role="img" aria-label="Diagram legend">',
        "<title>Diagram legend</title>",
        f"<style>{STYLE}</style>",
        f'<rect width="{width}" height="{height}" class="bg"/>',
        *out,
        "</svg>",
    ]) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("book", help="a book directory holding diagrams/sequences.py")
    parser.add_argument("--out", help="where to write, default <book>/src/diagrams")
    args = parser.parse_args()

    diagrams = load(args.book)
    check(diagrams, args.book)
    out = args.out or os.path.join(args.book, "src", "diagrams")
    os.makedirs(out, exist_ok=True)
    for name in os.listdir(out):
        if name.endswith(".svg") or name == "sequences-data.js":
            os.remove(os.path.join(out, name))

    with open(os.path.join(out, "legend.svg"), "w", encoding="utf-8") as f:
        f.write(render_legend())
    for d in diagrams:
        with open(os.path.join(out, d["id"] + ".svg"), "w", encoding="utf-8") as f:
            f.write(render_svg(d))
    data = {
        "kinds": {k: [v[0], v[3]] for k, v in KINDS.items()},
        "diagrams": {d["id"]: data_entry(d) for d in diagrams},
    }
    with open(os.path.join(out, "sequences-data.js"), "w", encoding="utf-8") as f:
        f.write("// Generated by docs/ci/render_sequences.py from diagrams/sequences.py. Do not edit.\n")
        f.write("window.LEZ_SEQUENCES = ")
        f.write(json.dumps(data, ensure_ascii=False, indent=1))
        f.write(";\n")
    print(f"wrote {len(diagrams)} diagrams and the legend to {os.path.normpath(out)}")


if __name__ == "__main__":
    main()
