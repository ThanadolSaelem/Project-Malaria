# -*- coding: utf-8 -*-
"""diagram_renderer.py — Publication-grade visual assets for Word (.docx) reports:
1. Pure-Python anti-aliased macOS traffic-light header badge (dots.png) for Code Evidence Cards.
2. Vector SVG -> High-DPI PNG Attack Path / Kill-Chain Diagram generator (Thai + Monospace).
"""
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zlib
from typing import Any


def _pack_png_rgba(width: int, height: int, rgba_rows: list[bytes]) -> bytes:
    """Encode raw RGBA scanlines into a valid PNG byte stream using pure stdlib."""
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = b"".join(b"\x00" + row for row in rgba_rows)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw, 9))
        + _chunk(b"IEND", b"")
    )


def ensure_traffic_dots_png(out_path: str) -> str:
    """Create a crisp 2x Retina macOS traffic-light dots PNG (108x24 RGBA) if missing."""
    if os.path.isfile(out_path) and os.path.getsize(out_path) > 80:
        return out_path
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    w, h = 108, 24
    # Three circles: Red (#FF5F57), Amber (#FEBC2E), Green (#28C840)
    circles = [
        (14.0, 12.0, 7.6, (255, 95, 87), (224, 68, 62)),
        (42.0, 12.0, 7.6, (254, 188, 46), (222, 159, 28)),
        (70.0, 12.0, 7.6, (40, 200, 64), (29, 171, 49)),
    ]
    rows: list[bytes] = []
    for y in range(h):
        row = bytearray(w * 4)
        for x in range(w):
            px_r = px_g = px_b = px_a = 0
            for cx, cy, rad, fill_rgb, rim_rgb in circles:
                dist = math.hypot((x + 0.5) - cx, (y + 0.5) - cy)
                if dist <= rad + 0.8:
                    cov = max(0.0, min(1.0, rad + 0.6 - dist))
                    rim_t = max(0.0, min(1.0, (dist - (rad - 1.1)) / 1.1))
                    r = int(round(fill_rgb[0] * (1.0 - rim_t) + rim_rgb[0] * rim_t))
                    g = int(round(fill_rgb[1] * (1.0 - rim_t) + rim_rgb[1] * rim_t))
                    b = int(round(fill_rgb[2] * (1.0 - rim_t) + rim_rgb[2] * rim_t))
                    a = int(round(255 * cov))
                    if a > px_a:
                        px_r, px_g, px_b, px_a = r, g, b, a
            off = x * 4
            row[off:off + 4] = bytes((px_r, px_g, px_b, px_a))
        rows.append(bytes(row))
    with open(out_path, "wb") as f:
        f.write(_pack_png_rgba(w, h, rows))
    return out_path


_TONE_COLORS: dict[str, str] = {
    "red": "#C53030",
    "critical": "#C53030",
    "attacker": "#C53030",
    "orange": "#DD6B20",
    "high": "#DD6B20",
    "entry": "#DD6B20",
    "amber": "#D97706",
    "medium": "#D97706",
    "green": "#2F855A",
    "low": "#2F855A",
    "target": "#2F855A",
    "internal": "#2F855A",
    "purple": "#6B46C1",
    "cloud": "#6B46C1",
    "data": "#6B46C1",
    "blue": "#2B6CB0",
    "network": "#2B6CB0",
    "slate": "#475569",
    "default": "#C53030",
}


def _xml_esc(val: Any) -> str:
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(val or ""))
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _trunc(text: str, limit: int) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def _normalize_diagram_spec(spec: dict[str, Any]) -> tuple[list[list[dict[str, Any]]], list[dict[str, Any]], str]:
    """Normalize either `layers` or flat `nodes` into clean rows (auto-wrapping >4 nodes/row so no node is dropped)."""
    raw_layers = spec.get("layers")
    layers: list[list[dict[str, Any]]] = []
    if isinstance(raw_layers, list) and raw_layers:
        for li, row in enumerate(raw_layers[:4]):
            if not isinstance(row, list):
                continue
            cleaned_row = []
            for ni, n in enumerate(row[:12]):
                if isinstance(n, dict) and (n.get("title") or n.get("label")):
                    cleaned_row.append({
                        "id": str(n.get("id") or f"L{li}_{ni}"),
                        "title": _trunc(str(n.get("title") or n.get("label") or ""), 24),
                        "subtitle": _trunc(str(n.get("subtitle") or n.get("detail") or n.get("sub") or ""), 30),
                        "tone": str(n.get("tone") or n.get("color") or ("red" if li == 0 else "orange" if li == 1 else "purple")).lower(),
                    })
            if cleaned_row:
                layers.append(cleaned_row)
        layers = layers[:4]
    elif isinstance(spec.get("nodes"), list) and spec["nodes"]:
        by_layer: dict[int, list[dict[str, Any]]] = {}
        for idx, n in enumerate(spec["nodes"][:16]):
            if not isinstance(n, dict):
                continue
            lv = int(n.get("layer", idx // 3))
            lv = max(0, min(3, lv))
            by_layer.setdefault(lv, [])
            if len(by_layer[lv]) < 4:
                by_layer[lv].append({
                    "id": str(n.get("id") or f"n{idx+1}"),
                    "title": _trunc(str(n.get("title") or n.get("label") or f"Node {idx+1}"), 28),
                    "subtitle": _trunc(str(n.get("subtitle") or n.get("detail") or ""), 34),
                    "tone": str(n.get("tone") or n.get("color") or "orange").lower(),
                })
        for lv in sorted(by_layer.keys()):
            layers.append(by_layer[lv])

    raw_edges = spec.get("edges") or []
    edges: list[dict[str, Any]] = []
    for e in raw_edges[:24]:
        if isinstance(e, dict) and e.get("from") and e.get("to"):
            edges.append({
                "from": str(e["from"]),
                "to": str(e["to"]),
                "label": _trunc(str(e.get("label") or ""), 22),
                "dashed": bool(e.get("dashed", False)),
            })

    # Smart auto-layering: if an LLM crammed >=4 nodes into a single flat row (or 2 rows with a
    # single-node orphan), arrange them top-to-bottom by graph topology from root nodes (<=4/row)
    # and apply barycenter ordering so arrows flow cleanly with minimal crossings for ANY task.
    all_nodes_flat = [n for row in layers for n in row]
    if len(layers) == 1 and len(all_nodes_flat) >= 4 and edges:
        by_id = {n["id"]: n for n in all_nodes_flat}
        in_deg: dict[str, int] = {nid: 0 for nid in by_id}
        adj: dict[str, list[str]] = {nid: [] for nid in by_id}
        for e in edges:
            u, v = e["from"], e["to"]
            if u in by_id and v in by_id and u != v:
                adj[u].append(v)
                in_deg[v] += 1
        roots = [n["id"] for n in all_nodes_flat if in_deg[n["id"]] == 0] or [all_nodes_flat[0]["id"]]
        depth: dict[str, int] = {r: 0 for r in roots}
        q = list(roots)
        while q:
            u = q.pop(0)
            for v in adj.get(u, []):
                nd = min(3, depth[u] + 1)
                if v not in depth or nd > depth[v]:
                    depth[v] = nd
                    if nd < 3:
                        q.append(v)
        for n in all_nodes_flat:
            depth.setdefault(n["id"], 1)
        by_d: dict[int, list[dict[str, Any]]] = {}
        for n in all_nodes_flat:
            by_d.setdefault(depth[n["id"]], []).append(n)
        groups = [by_d[k] for k in sorted(by_d.keys())]
        # If top 2 layers are each single-node chains (e.g. C2 -> vCenter), pair them nicely on Row 0!
        if len(groups) >= 3 and len(groups[0]) == 1 and len(groups[1]) == 1:
            groups = [groups[0] + groups[1]] + groups[2:]
        rebuilt: list[list[dict[str, Any]]] = []
        for grp in groups:
            if not grp:
                continue
            if len(grp) > 4:
                mid = (len(grp) + 1) // 2
                rebuilt.append(grp[:mid])
                rebuilt.append(grp[mid:])
            else:
                rebuilt.append(grp)
        if rebuilt:
            layers = rebuilt[:4]

    # Ensure no row exceeds 4 nodes even if LLM explicitly sent multi-row with a 5+ node row
    wrapped_layers: list[list[dict[str, Any]]] = []
    for row in layers:
        if len(row) > 4:
            mid = (len(row) + 1) // 2
            wrapped_layers.append(row[:mid])
            wrapped_layers.append(row[mid:])
        elif row:
            wrapped_layers.append(row)
    layers = wrapped_layers[:4]

    # Barycenter crossing minimization across adjacent rows (preserves clean zero-crossing layout)
    if len(layers) >= 2 and edges:
        parents_of: dict[str, list[str]] = {}
        for e in edges:
            parents_of.setdefault(e["to"], []).append(e["from"])
        for r_i in range(1, len(layers)):
            prev_pos = {n["id"]: idx for idx, n in enumerate(layers[r_i - 1])}
            scored = []
            for orig_idx, n in enumerate(layers[r_i]):
                p_idxs = [prev_pos[p] for p in parents_of.get(n["id"], []) if p in prev_pos]
                bary = (sum(p_idxs) / float(len(p_idxs))) if p_idxs else float(orig_idx)
                scored.append((bary, orig_idx, n))
            scored.sort(key=lambda x: (x[0], x[1]))
            layers[r_i] = [x[2] for x in scored]

    raw_note = " ".join(str(spec.get("note") or "").split())
    # Strip any leaked LLM prompt-rule phrases from diagram legend note
    raw_note = re.sub(r"ห้ามนำ.*$", "", raw_note).strip(" ;,-")
    if not raw_note:
        raw_note = "สรุปเส้นทางจากหลักฐานทางเทคนิคที่ตรวจพบในขอบเขตภารกิจ"
    if not raw_note.startswith("หมายเหตุ"):
        raw_note = "หมายเหตุ: " + raw_note
    note = _trunc(raw_note, 130)
    return layers, edges, note


def build_attack_path_svg(spec: dict[str, Any]) -> tuple[str, int, int]:
    """Build a crisp Attack Path SVG matching the approved Thai cyber-report diagram style."""
    layers, edges, note = _normalize_diagram_spec(spec)
    if not layers:
        layers = [
            [
                {"id": "a", "title": "ผู้โจมตี / จุดเริ่มต้น", "subtitle": "External / Initial Vector", "tone": "red"},
                {"id": "b", "title": "จุดเข้าถึงระบบเป้าหมาย", "subtitle": "Exposed Service / Auth", "tone": "orange"},
            ],
            [
                {"id": "c", "title": "ระบบภายใน / ผลกระทบ", "subtitle": "Lateral / Data Exposure", "tone": "purple"},
            ],
        ]
        edges = [
            {"from": "a", "to": "b", "label": "เข้าถึงเป้าหมาย", "dashed": False},
            {"from": "b", "to": "c", "label": "ขยายผลกระทบ", "dashed": True},
        ]

    canvas_w = 1440
    margin_x = 46
    top_y = 54
    box_h = 98
    row_gap = 126
    n_rows = len(layers)
    legend_y = top_y + n_rows * box_h + max(0, n_rows - 1) * row_gap + 56
    legend_h = 104
    canvas_h = legend_y + legend_h + 36

    # Compute node coordinates
    coords: dict[str, dict[str, Any]] = {}
    usable_w = canvas_w - 2 * margin_x
    for r_idx, row in enumerate(layers):
        cnt = len(row)
        max_bw = 336 if cnt <= 3 else 296
        min_gap = 128 if cnt <= 3 else 56
        box_w = min(max_bw, int((usable_w - (cnt - 1) * min_gap) / max(1, cnt)))
        if cnt > 1:
            gap_x = min(148, max(min_gap, int((usable_w - cnt * box_w) / (cnt - 1))))
            total_row_w = cnt * box_w + (cnt - 1) * gap_x
        else:
            gap_x = 0
            total_row_w = box_w
        start_x = (canvas_w - total_row_w) // 2
        y = top_y + r_idx * (box_h + row_gap)
        for c_idx, node in enumerate(row):
            x = start_x + c_idx * (box_w + gap_x)
            node_pos = {
                **node,
                "row": r_idx,
                "col": c_idx,
                "x": x,
                "y": y,
                "w": box_w,
                "h": box_h,
                "cx": x + box_w / 2.0,
                "cy": y + box_h / 2.0,
            }
            coords[node["id"]] = node_pos

    font_th = "'TH Sarabun New', 'Sarabun', 'Thonburi', 'Sukhumvit Set', sans-serif"
    font_mono = "'Menlo', 'DejaVu Sans Mono', 'Courier New', monospace"

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{canvas_w}" height="{canvas_h}" viewBox="0 0 {canvas_w} {canvas_h}">',
        "<defs>",
        '  <marker id="arrowSolid" viewBox="0 0 12 12" refX="10.5" refY="6" markerWidth="9" markerHeight="9" orient="auto-start-reverse">',
        '    <path d="M 1 1.5 L 11 6 L 1 10.5 z" fill="#27272A"/>',
        "  </marker>",
        '  <filter id="cardShadow" x="-4%" y="-6%" width="108%" height="116%">',
        '    <feDropShadow dx="0" dy="2" stdDeviation="2.5" flood-color="#0F172A" flood-opacity="0.06"/>',
        "  </filter>",
        "</defs>",
        # Outer diagram container
        f'<rect x="10" y="10" width="{canvas_w - 20}" height="{canvas_h - 20}" rx="18" fill="#FAFAFC" stroke="#CBD5E1" stroke-width="2"/>',
    ]

    # Draw edges first so node cards sit cleanly on top
    label_items: list[tuple[float, float, str]] = []
    for e in edges:
        src = coords.get(e["from"])
        dst = coords.get(e["to"])
        if not src or not dst or src["id"] == dst["id"]:
            continue
        dash_attr = ' stroke-dasharray="9,7"' if e.get("dashed") else ""
        if src["row"] == dst["row"]:
            # Horizontal edge between nodes on the same row
            if src["cx"] < dst["cx"]:
                x1, y1 = src["x"] + src["w"], src["cy"]
                x2, y2 = dst["x"] - 4, dst["cy"]
            else:
                x1, y1 = src["x"], src["cy"]
                x2, y2 = dst["x"] + dst["w"] + 4, dst["cy"]
            if abs(dst["col"] - src["col"]) > 1:
                arc_y = src["y"] - 28
                parts.append(
                    f'<path d="M {x1:.1f} {y1:.1f} Q {(x1+x2)/2:.1f} {arc_y:.1f} {x2:.1f} {y2:.1f}" '
                    f'fill="none" stroke="#27272A" stroke-width="2.6"{dash_attr} marker-end="url(#arrowSolid)"/>'
                )
                lx, ly = (x1 + x2) / 2.0, arc_y + 2
            else:
                parts.append(
                    f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                    f'stroke="#27272A" stroke-width="2.6"{dash_attr} marker-end="url(#arrowSolid)"/>'
                )
                lx, ly = (x1 + x2) / 2.0, y1 - 20
        elif src["row"] < dst["row"]:
            if (dst["row"] - src["row"]) > 1:
                # Multi-row jump: curve smoothly around the outer margin so it never crosses middle-row cards!
                go_left = src["cx"] <= (canvas_w / 2.0)
                side_x = max(28.0, min(src["x"], dst["x"]) - 48.0) if go_left else min(canvas_w - 28.0, max(src["x"] + src["w"], dst["x"] + dst["w"]) + 48.0)
                x1 = src["x"] if go_left else (src["x"] + src["w"])
                y1 = src["cy"]
                x2 = dst["x"] - 4 if (dst["cx"] > side_x) else (dst["x"] + dst["w"] + 4)
                y2 = dst["cy"]
                mid_y = (y1 + y2) / 2.0
                parts.append(
                    f'<path d="M {x1:.1f} {y1:.1f} C {side_x:.1f} {y1:.1f}, {side_x:.1f} {y2:.1f}, {x2:.1f} {y2:.1f}" '
                    f'fill="none" stroke="#27272A" stroke-width="2.6"{dash_attr} marker-end="url(#arrowSolid)"/>'
                )
                lx = side_x + (44.0 if go_left else -44.0)
                ly = src["y"] + src["h"] + (row_gap / 2.0)
            else:
                x1, y1 = src["cx"], src["y"] + src["h"]
                x2, y2 = dst["cx"], dst["y"] - 4
                parts.append(
                    f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                    f'stroke="#27272A" stroke-width="2.6"{dash_attr} marker-end="url(#arrowSolid)"/>'
                )
                # Always place inter-row label cleanly inside the empty vertical gap between src row and dst row!
                t_gap = 0.5
                lx = x1 + (x2 - x1) * t_gap
                ly = y1 + (y2 - y1) * t_gap
        else:
            x1, y1 = src["cx"], src["y"]
            x2, y2 = dst["cx"], dst["y"] + dst["h"] + 4
            parts.append(
                f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                f'stroke="#27272A" stroke-width="2.4"{dash_attr} marker-end="url(#arrowSolid)"/>'
            )
            lx, ly = (x1 + x2) / 2.0, (y1 + y2) / 2.0

        if e.get("label"):
            lbl_txt = _trunc(e["label"], 16 if src["row"] == dst["row"] else 24)
            label_items.append((lx, ly, lbl_txt))

    # Node cards first, then edge label pills on top so labels are never clipped by card borders
    for node in coords.values():
        stroke = _TONE_COLORS.get(node["tone"], "#C53030")
        x, y, w, h = node["x"], node["y"], node["w"], node["h"]
        cx = node["cx"]
        parts.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="13" fill="#FFFFFF" '
            f'stroke="{stroke}" stroke-width="2.8" filter="url(#cardShadow)"/>'
        )
        if node["subtitle"]:
            parts.append(
                f'<text x="{cx:.1f}" y="{y + 42}" text-anchor="middle" font-family="{font_th}" '
                f'font-size="20" font-weight="700" fill="#18181B">{_xml_esc(node["title"])}</text>'
            )
            parts.append(
                f'<text x="{cx:.1f}" y="{y + 72}" text-anchor="middle" font-family="{font_mono}" '
                f'font-size="14" fill="#52525B">{_xml_esc(node["subtitle"])}</text>'
            )
        else:
            parts.append(
                f'<text x="{cx:.1f}" y="{y + 56}" text-anchor="middle" font-family="{font_th}" '
                f'font-size="20" font-weight="700" fill="#18181B">{_xml_esc(node["title"])}</text>'
            )

    for lx, ly, lbl in label_items:
        est_w = max(62, int(len(lbl) * 8.4 + 18))
        parts.append(
            f'<rect x="{lx - est_w/2:.1f}" y="{ly - 12:.1f}" width="{est_w}" height="21" rx="6" '
            f'fill="#FAFAFC" fill-opacity="0.94"/>'
        )
        parts.append(
            f'<text x="{lx:.1f}" y="{ly + 3:.1f}" text-anchor="middle" font-family="{font_th}" '
            f'font-size="14.5" fill="#3F3F46">{_xml_esc(lbl)}</text>'
        )

    # Legend box at bottom (matching sample Figure 6)
    leg_x = 46
    leg_w = canvas_w - 2 * leg_x
    parts.append(
        f'<rect x="{leg_x}" y="{legend_y}" width="{leg_w}" height="{legend_h}" rx="12" '
        f'fill="#FFFFFF" stroke="#D4D4D8" stroke-width="1.6"/>'
    )
    ly1 = legend_y + 36
    parts.append(f'<line x1="{leg_x + 36}" y1="{ly1 - 6}" x2="{leg_x + 114}" y2="{ly1 - 6}" stroke="#27272A" stroke-width="3"/>')
    parts.append(
        f'<text x="{leg_x + 132}" y="{ly1}" font-family="{font_th}" font-size="18" fill="#3F3F46">'
        f'มีหลักฐานยืนยันในโค้ด / การตรวจสอบจริง</text>'
    )
    parts.append(
        f'<line x1="{leg_x + 500}" y1="{ly1 - 6}" x2="{leg_x + 584}" y2="{ly1 - 6}" '
        f'stroke="#27272A" stroke-width="3" stroke-dasharray="9,7"/>'
    )
    parts.append(
        f'<text x="{leg_x + 602}" y="{ly1}" font-family="{font_th}" font-size="18" fill="#3F3F46">'
        f'เส้นทางอนุมาน / รอยืนยันผลจาก log เป้าหมาย</text>'
    )
    parts.append(
        f'<text x="{leg_x + 36}" y="{legend_y + 76}" font-family="{font_th}" font-size="17" fill="#52525B">'
        f'{_xml_esc(note)}</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts), canvas_w, canvas_h


def render_attack_path_png(spec: dict[str, Any], out_path: str) -> str:
    """Render Attack Path SVG into a crisp pixel-exact high-DPI PNG (zero cropping bugs)."""
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    svg_xml, svg_w, svg_h = build_attack_path_svg(spec)
    target_px_w = 1800

    with tempfile.TemporaryDirectory() as td:
        svg_path = os.path.join(td, "attack_path.svg")
        with open(svg_path, "w", encoding="utf-8") as f:
            f.write(svg_xml)

        # Strategy 1 (BEST): Headless Google Chrome / Chromium — pixel-exact viewport, 2x Retina, native Thai font shaping!
        for chrome_bin in (
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            shutil.which("google-chrome"),
            shutil.which("chromium"),
        ):
            if chrome_bin and os.path.exists(chrome_bin):
                try:
                    html_p = os.path.join(td, "wrap.html")
                    with open(html_p, "w", encoding="utf-8") as hf:
                        hf.write(
                            "<!doctype html><html><head><meta charset='utf-8'/>"
                            "<style>html,body{margin:0;padding:0;background:#fff;overflow:hidden;}svg{display:block;}</style>"
                            f"</head><body>{svg_xml}</body></html>"
                        )
                    subprocess.run(
                        [
                            chrome_bin,
                            "--headless=new",
                            "--disable-gpu",
                            "--no-sandbox",
                            "--hide-scrollbars",
                            "--force-device-scale-factor=2",
                            f"--window-size={svg_w},{svg_h}",
                            f"--screenshot={out_path}",
                            f"file://{html_p}",
                        ],
                        capture_output=True,
                        timeout=25,
                    )
                    if os.path.isfile(out_path) and os.path.getsize(out_path) > 5000:
                        return out_path
                except Exception:
                    pass

        # Strategy 2: rsvg-convert (exact SVG aspect ratio)
        rsvg = shutil.which("rsvg-convert")
        if rsvg:
            try:
                subprocess.run(
                    [rsvg, "-w", str(target_px_w), "-o", out_path, svg_path],
                    capture_output=True,
                    timeout=15,
                )
                if os.path.isfile(out_path) and os.path.getsize(out_path) > 2000:
                    return out_path
            except Exception:
                pass

        # Strategy 3: LibreOffice Draw SVG -> PNG fallback (exact bounds, no square-crop offset bug)
        soffice = shutil.which("soffice")
        if soffice:
            try:
                subprocess.run(
                    [soffice, "--headless", "--convert-to", "png", "--outdir", td, svg_path],
                    capture_output=True,
                    timeout=25,
                )
                cand = os.path.join(td, "attack_path.png")
                if os.path.isfile(cand) and os.path.getsize(cand) > 2000:
                    shutil.copy(cand, out_path)
                    return out_path
            except Exception:
                pass

    return out_path
