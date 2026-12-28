# -*- coding: utf-8 -*-
"""build_report.py: NCSA TLP:AMBER report builder (house style of the approved edition (Sarabun, justified body, continuous figure numbers)).

Keeps everything from TEMPLATE (headers, footers, TLP badges, embedded Sarabun font, styles)
and replaces only the body. TEMPLATE = the latest approved report .docx (preferred) or template.docx.
"""
import os, re, shutil, struct, zipfile
import xml.etree.ElementTree as ET


_ILLEGAL_XML_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ud800-\udfff\ufffe\uffff]"
)

_PPR_ORDER = {
    name: idx
    for idx, name in enumerate([
        "pStyle", "keepNext", "keepLines", "pageBreakBefore", "framePr",
        "widowControl", "numPr", "suppressLineNumbers", "pBdr", "shd", "tabs",
        "suppressAutoHyphens", "kinsoku", "wordWrap", "overflowPunct",
        "topLinePunct", "autoSpaceDE", "autoSpaceDN", "bidi", "adjustRightInd",
        "snapToGrid", "spacing", "ind", "contextualSpacing", "mirrorIndents",
        "suppressOverlap", "jc", "textDirection", "textAlignment",
        "textboxTightWrap", "outlineLvl", "divId", "cnfStyle", "rPr", "sectPr",
        "pPrChange",
    ])
}

_WP_WRAP_RE = re.compile(
    r"<wp:(?:wrapNone|wrapSquare|wrapTight|wrapThrough|wrapTopAndBottom)\b"
)


def _split_top_level_xml(fragment):
    """Split an XML fragment into top-level child element chunks without altering prefixes."""
    chunks = []
    pos, n = 0, len(fragment)
    while pos < n:
        lt = fragment.find("<", pos)
        if lt < 0:
            break
        if fragment.startswith("<!--", lt):
            end = fragment.find("-->", lt + 4)
            if end < 0:
                return None
            pos = end + 3
            continue
        m = re.match(r"<([A-Za-z0-9_:-]+)(?:\s[^<>]*?)?(/?)>", fragment[lt:])
        if not m:
            return None
        tag_full, self_close = m.group(1), m.group(2)
        if self_close == "/":
            end = lt + m.end()
            chunks.append((tag_full.split(":")[-1], fragment[lt:end]))
            pos = end
            continue
        depth = 1
        scan = lt + m.end()
        open_pat = re.compile(r"<(/?)" + re.escape(tag_full) + r"(?=[\s/>])[^<>]*?(/?)>")
        while depth > 0:
            nm = open_pat.search(fragment, scan)
            if not nm:
                return None
            if nm.group(1) == "/":
                depth -= 1
            elif nm.group(2) != "/":
                depth += 1
            scan = nm.end()
        chunks.append((tag_full.split(":")[-1], fragment[lt:scan]))
        pos = scan
    return chunks


def _sort_ppr_children(xml_text):
    """Reorder direct children inside <w:pPr>...</w:pPr> to strict OOXML XSD sequence order."""
    def _fix_ppr(match):
        inner = match.group(1)
        chunks = _split_top_level_xml(inner)
        if not chunks or len(chunks) <= 1:
            return match.group(0)
        indexed = list(enumerate(chunks))
        sorted_chunks = sorted(
            indexed,
            key=lambda item: (_PPR_ORDER.get(item[1][0], 999), item[0]),
        )
        if [c[1][1] for c in sorted_chunks] == [c[1] for c in chunks]:
            return match.group(0)
        return "<w:pPr>" + "".join(c[1][1] for c in sorted_chunks) + "</w:pPr>"

    return re.sub(r"<w:pPr>(.*?)</w:pPr>", _fix_ppr, xml_text, flags=re.S)


def _fix_wp_anchors(xml_text):
    """Ensure every <wp:anchor> has required EG_WrapType (<wp:wrapNone/>) and <a:avLst/>."""
    def _fix_anchor(match):
        block = match.group(0)
        if not _WP_WRAP_RE.search(block) and "<wp:docPr" in block:
            insert = (
                "" if "<wp:effectExtent" in block
                else '<wp:effectExtent l="0" t="0" r="0" b="0"/>'
            ) + "<wp:wrapNone/>"
            block = block.replace("<wp:docPr", insert + "<wp:docPr", 1)
        block = re.sub(
            r'<a:prstGeom\s+prst="([^"]+)"\s*/>',
            r'<a:prstGeom prst="\1"><a:avLst/></a:prstGeom>',
            block,
        )
        return block

    return re.sub(r"<wp:anchor\b.*?</wp:anchor>", _fix_anchor, xml_text, flags=re.S)


def _dedup_docpr_ids(xml_text):
    """Ensure every <wp:docPr id="..."/> in an XML part has a unique positive integer id."""
    seen = set()
    next_id = 1
    existing_nums = [int(x) for x in re.findall(r'<wp:docPr\b[^>]*\bid="(\d+)"', xml_text)]
    if existing_nums:
        next_id = max(existing_nums) + 1

    def _fix_id(match):
        nonlocal next_id
        tag = match.group(0)
        im = re.search(r'\bid="(\d+)"', tag)
        if not im:
            return tag
        val = int(im.group(1))
        if val > 0 and val not in seen:
            seen.add(val)
            return tag
        while next_id in seen or next_id <= 0:
            next_id += 1
        new_id = next_id
        seen.add(new_id)
        next_id += 1
        return re.sub(r'\bid="\d+"', f'id="{new_id}"', tag, count=1)

    return re.sub(r"<wp:docPr\b[^>]*/?>", _fix_id, xml_text)


def sanitize_ooxml_part(xml_text, part_name=""):
    """Prefix-preserving OOXML sanitizer for Microsoft Word strict compatibility."""
    if not xml_text:
        return xml_text
    cleaned = _ILLEGAL_XML_RE.sub("", xml_text)
    cleaned = _fix_wp_anchors(cleaned)
    cleaned = _sort_ppr_children(cleaned)
    cleaned = _dedup_docpr_ids(cleaned)
    # WordprocessingML requires hdr/ftr/tc containers not to end directly on </w:tbl>
    trailing_p = '<w:p><w:pPr><w:spacing w:before="0" w:after="0" w:line="20" w:lineRule="exact"/></w:pPr></w:p>'
    if part_name.endswith(".xml") and ("/header" in part_name or "/footer" in part_name):
        cleaned = re.sub(r"</w:tbl>(\s*</w:(?:hdr|ftr)>)", "</w:tbl>" + trailing_p + r"\1", cleaned)
    cleaned = re.sub(r"</w:tbl>(\s*</w:tc>)", "</w:tbl><w:p/>" + r"\1", cleaned)
    # Only accept sanitized output if it still parses cleanly
    ET.fromstring(cleaned.encode("utf-8"))
    return cleaned


def _read_image_dims(path):
    """Read (width, height) using PIL if available, else pure-stdlib PNG/JPEG header parser."""
    try:
        from PIL import Image
        return Image.open(path).size
    except Exception:
        pass
    try:
        with open(path, "rb") as f:
            head = f.read(32)
            if len(head) >= 24 and head[:8] == b"\x89PNG\r\n\x1a\n":
                w, h = struct.unpack(">II", head[16:24])
                if w > 0 and h > 0:
                    return w, h
            if head[:2] == b"\xff\xd8":
                f.seek(2)
                while True:
                    marker = f.read(2)
                    if len(marker) < 2 or marker[0] != 0xFF:
                        break
                    m = marker[1]
                    while m == 0xFF:
                        b = f.read(1)
                        if not b:
                            break
                        m = b[0]
                    if m in (0xC0, 0xC1, 0xC2, 0xC3):
                        seg = f.read(7)
                        if len(seg) == 7:
                            _, _, h, w = struct.unpack(">BHH", seg[:5])
                            if w > 0 and h > 0:
                                return w, h
                        break
                    sz_raw = f.read(2)
                    if len(sz_raw) < 2:
                        break
                    sz = struct.unpack(">H", sz_raw)[0]
                    if sz < 2:
                        break
                    f.seek(sz - 2, 1)
    except Exception:
        pass
    return 1600, 900

CONTENT_W = 9071            # twips: A4 21.0 cm minus left 3.00 cm and right 2.00 cm = 16.0 cm
IMG_W = 5760000             # EMU: 16.0 cm (full content width)
IMG_MAX_H = 4320000         # EMU: 12.0 cm, keeps two framed figures per page
PGMAR = ('<w:pgMar w:top="1123" w:right="1134" w:bottom="648" w:left="1701" '
         'w:header="680" w:footer="680" w:gutter="0"/>')
RF = ('<w:rFonts w:ascii="Sarabun" w:eastAsia="Sarabun" '
      'w:hAnsi="Sarabun" w:cs="Sarabun"/>')
RF_NCSA = ('<w:rFonts w:ascii="TH SarabunPSK" w:eastAsia="Sarabun" '
           'w:hAnsi="TH SarabunPSK" w:cs="TH SarabunPSK"/>')
RF_TH = ('<w:rFonts w:ascii="TH Sarabun New" w:eastAsia="TH Sarabun New" '
         'w:hAnsi="TH Sarabun New" w:cs="TH Sarabun New"/>')
MONO = ('<w:rFonts w:ascii="Menlo" w:eastAsia="Menlo" '
        'w:hAnsi="Menlo" w:cs="TH Sarabun New"/>')
MONO_NCSA = ('<w:rFonts w:ascii="Courier New" w:eastAsia="Courier New" '
             'w:hAnsi="Courier New" w:cs="TH SarabunPSK"/>')
IMG_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"
_CJK_RUN_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff]+")

_SEVERITY_STYLES = {
    # Thai & English severity badges -> (fill_hex, text_hex)
    "สูงมาก": ("FEE2E2", "991B1B"),
    "วิกฤต": ("FEE2E2", "991B1B"),
    "critical": ("FEE2E2", "991B1B"),
    "สูง": ("FFEDD5", "9A3412"),
    "high": ("FFEDD5", "9A3412"),
    "ปานกลาง": ("FEF3C7", "92400E"),
    "กลาง": ("FEF3C7", "92400E"),
    "medium": ("FEF3C7", "92400E"),
    "ต่ำ": ("DCFCE7", "166534"),
    "low": ("DCFCE7", "166534"),
    "ข้อมูล": ("E0F2FE", "075985"),
    "info": ("E0F2FE", "075985"),
    "informational": ("E0F2FE", "075985"),
}


def _match_severity_badge(cell_text):
    raw = " ".join(str(cell_text or "").strip().split())
    if not raw or len(raw) > 26:
        return None
    low = raw.lower()
    if low in _SEVERITY_STYLES:
        return _SEVERITY_STYLES[low]
    # Handle "สูงมาก (Critical)" or "Critical (9.8)"
    head = re.split(r"[\s(/]+", low)[0]
    if head in _SEVERITY_STYLES:
        return _SEVERITY_STYLES[head]
    return None


def _auto_table_widths(rows, total_w):
    """Compute proportional column widths so narrow ID/Risk columns stay compact and descriptions expand."""
    if not rows:
        return [total_w]
    ncol = max(len(r) for r in rows)
    if ncol <= 1:
        return [total_w]

    col_weights = []
    min_caps = []
    hdr_row = rows[0] if rows else []
    for c in range(ncol):
        hdr_txt = str(hdr_row[c] if c < len(hdr_row) else "").strip()
        hdr_low = hdr_txt.lower()
        body_vals = [str(r[c]) for r in rows[1:] if c < len(r)]
        body_lens = [len(v) for v in body_vals]
        avg_len = (sum(body_lens) / len(body_lens)) if body_lens else max(len(hdr_txt), 8)
        max_len = max(body_lens + [len(hdr_txt), 4])

        if hdr_low in ("ลำดับ", "ลำดับที่", "ข้อ", "ข้อที่", "#", "no.", "no", "index") or hdr_low.startswith("ลำดับ"):
            w = 8.5
            mc = max(840, int(total_w * 0.095))
        elif any(k in hdr_low for k in ("ระดับเสี่ยง", "ความรุนแรง", "ความเสี่ยง", "ระดับ", "severity", "risk")):
            w = 15.0
            mc = max(1300, int(total_w * 0.145))
        elif any(k in hdr_low for k in ("สถานะ", "status")):
            longest_status = max([len(v.strip()) for v in body_vals] + [len(hdr_txt), 6])
            w = min(24.0, max(16.0, longest_status * 0.92))
            mc = max(1500, int(total_w * 0.165))
        elif any(k in hdr_low for k in ("วันที่", "date")):
            w = 15.5
            mc = max(1380, int(total_w * 0.152))
        elif any(k in hdr_low for k in ("แหล่งข้อมูล", "โดเมน", "หมวดหมู่", "ประเภท", "tactic", "แหล่งหลักฐาน", "threat actor")):
            w = min(30.0, max(23.0, avg_len * 0.92))
            mc = max(2480, int(total_w * 0.27))
        else:
            w = min(72.0, max(18.0, avg_len * 0.85 + min(max_len, 80) * 0.22))
            mc = max(900, int(total_w * 0.10))
        col_weights.append(w)
        min_caps.append(mc)

    total_weight = sum(col_weights) or float(ncol)
    widths = [max(min_caps[idx], int(round(total_w * w / total_weight))) for idx, w in enumerate(col_weights)]
    diff = total_w - sum(widths)
    widest_idx = max(range(ncol), key=lambda idx: widths[idx])
    widths[widest_idx] += diff
    return widths


def _insert_url_break_hints(text):
    """Insert zero-width break opportunities after '/' inside long URLs so table cells wrap cleanly."""
    def _brk(m):
        u = m.group(0)
        if len(u) <= 28:
            return u
        parts = u.split("://", 1)
        if len(parts) == 2:
            return parts[0] + "://" + parts[1].replace("/", "/\u200b")
        return u.replace("/", "/\u200b")
    return re.sub(r"https?://\S+", _brk, str(text or ""))


def _fix_thai_latin_spacing(text):
    """Restore missing spaces at obvious Thai<->Latin/bracket boundaries without altering URLs, paths, or emails."""
    s = str(text or "")
    tokens = []
    def _stash(m):
        tokens.append(m.group(0))
        return f"\x00TK{len(tokens) - 1}\x00"
    s = re.sub(r"https?://\S+|[\w.\-]+(?:@|\[\.\])[\w.\-\[\]]+|/[A-Za-z0-9_.\-/]+", _stash, s)
    s = re.sub(r"\)([\u0e00-\u0e7f])", r") \1", s)
    s = re.sub(r"([A-Za-z])([\u0e00-\u0e7f])", lambda m: (
        m.group(0) if m.group(1) in ("x",) else f"{m.group(1)} {m.group(2)}"
    ), s)
    for i, tk in enumerate(tokens):
        s = s.replace(f"\x00TK{i}\x00", tk)
    s = re.sub(r"(\[\.\][a-z]{2,6})([\u0e00-\u0e7f])", r"\1 \2", s)
    return s


def _clamp_spacing_pt(spacing_pt, min_pt=-0.30, max_pt=0.60):
    """Clamp per-run character spacing (pt): safe condense <= 0.3pt, expand <= 0.6pt."""
    try:
        val = float(spacing_pt or 0.0)
    except (TypeError, ValueError):
        return 0.0
    return max(min_pt, min(max_pt, val))


def _smart_col_align(rows, col_widths, explicit=None):
    """Infer clean NCSA column alignment: center index/risk/status columns, left-align prose."""
    ncol = len(col_widths)
    if explicit and len(explicit) == ncol:
        return list(explicit)
    hdr_row = rows[0] if rows else []
    aligns = []
    for c in range(ncol):
        hdr_low = str(hdr_row[c] if c < len(hdr_row) else "").strip().lower()
        if any(k in hdr_low for k in ("ลำดับ", "ข้อ", "#", "no.", "ระดับเสี่ยง", "ความเสี่ยง", "ระดับ", "ความรุนแรง", "สถานะ", "severity", "risk", "status", "โดเมน")):
            if "โดเมน /" in hdr_low or "ระบบ" in hdr_low:
                aligns.append("left")
            else:
                aligns.append("center")
        else:
            aligns.append("left")
    return aligns


_SEVERITY_TEXT_COLORS = {
    "สูงมาก": "C00000",
    "วิกฤต": "C00000",
    "critical": "C00000",
    "สูง": "C00000",
    "high": "C00000",
    "ปานกลาง": "C55A11",
    "กลาง": "C55A11",
    "medium": "C55A11",
    "ต่ำ": "548235",
    "low": "548235",
}


def _rescale_widths(widths, total_w):
    if not widths:
        return [total_w]
    cur = sum(widths)
    if cur <= 0:
        base = total_w // len(widths)
        return [base] * (len(widths) - 1) + [total_w - base * (len(widths) - 1)]
    if abs(cur - total_w) <= 4:
        out = list(widths)
        out[-1] += total_w - sum(out)
        return out
    scaled = [max(560, int(round(w * total_w / float(cur)))) for w in widths]
    widest = max(range(len(scaled)), key=lambda i: scaled[i])
    scaled[widest] += total_w - sum(scaled)
    return scaled


def _esc(t):
    s = _ILLEGAL_XML_RE.sub("", str(t))
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _run(text="", b=False, sz=32, color="111111", tab=False, font=RF, spacing_pt=0.0):
    bb = "<w:b/><w:bCs/>" if b else ""
    sp_twips = int(round(float(spacing_pt or 0.0) * 20))
    sp = f'<w:spacing w:val="{sp_twips}"/>' if sp_twips != 0 else ""
    t = f'<w:t xml:space="preserve">{_esc(text)}</w:t>' if text != "" else ""
    return (f'<w:r><w:rPr>{font}{bb}<w:color w:val="{color}"/>{sp}<w:sz w:val="{sz}"/>'
            f'<w:szCs w:val="{sz}"/></w:rPr>{"<w:tab/>" if tab else ""}{t}</w:r>')


def _p(runs, jc="both", before=0, after=0, ind="", keep=False, pbb=False, sz=32, font=RF, line=276, line_rule="auto", tabs="", p_bdr=""):
    j = f'<w:jc w:val="{jc}"/>' if jc else ""
    k = "<w:keepNext/>" if keep else ""
    pb = "<w:pageBreakBefore/>" if pbb else ""
    # Strict OOXML CT_PPrBase sequence: keepNext, pageBreakBefore, pBdr, tabs, spacing, ind, jc, rPr
    return (f'<w:p><w:pPr>{k}{pb}{p_bdr}{tabs}<w:spacing w:before="{before}" w:after="{after}" '
            f'w:line="{line}" w:lineRule="{line_rule}"/>{ind}{j}<w:rPr>{font}<w:sz w:val="{sz}"/>'
            f'<w:szCs w:val="{sz}"/></w:rPr></w:pPr>{runs}</w:p>')


class Report:
    def __init__(self, template, fig_numbering="continuous", style_profile="auto"):
        """fig_numbering: 'continuous' (approved: 1..N across the whole report) or 'per_section'.
        style_profile:
          - 'ncsa_amber': exact NCSA สกมช. TLP:AMBER house style (TH SarabunPSK 16pt, thaiDistribute,
            whole-bold continuous figure captions, BFBFBF/E7E6E6 grey tables, F7F7F7 code frames, zero em-dashes).
          - 'modern': analyst visual style (TH Sarabun New, macOS code cards, severity badges, warm callouts).
          - 'auto': selects 'ncsa_amber' for official NCSA template.docx and 'modern' for TH Sarabun New shells.
        """
        self.template = os.path.abspath(template)
        header_xml_concat = ""
        with zipfile.ZipFile(self.template) as z:
            self._names = z.namelist()
            doc = z.read("word/document.xml").decode("utf-8")
            self._rels = z.read("word/_rels/document.xml.rels").decode("utf-8")
            keep = set()
            for n in self._names:  # media still used by headers/footers
                if re.match(r"word/_rels/(header|footer)\d*\.xml\.rels$", n):
                    keep |= {"word/" + m for m in re.findall(r'Target="(media/[^"]+)"', z.read(n).decode())}
                if re.match(r"word/(header|footer)\d*\.xml$", n):
                    header_xml_concat += z.read(n).decode("utf-8", errors="ignore")

        # Detect whether template uses TH Sarabun New layout (modern analyst reports) vs official NCSA TLP:AMBER
        self._use_th_sarabun = ("TH Sarabun New" in header_xml_concat) or ("TH Sarabun New" in doc[:4000])
        prof = str(style_profile or "auto").strip().lower()
        if prof == "ncsa_amber":
            self._ncsa_amber = True
        elif prof == "modern":
            self._ncsa_amber = False
        else:
            self._ncsa_amber = (not self._use_th_sarabun) and (
                os.path.basename(self.template).lower() == "template.docx"
                or "ฝ่ายปฏิบัติการทางไซเบอร์" in header_xml_concat
                or "TLP : AMBER" in header_xml_concat
                or "TLP:AMBER" in header_xml_concat
            )
        self.style_profile = "ncsa_amber" if self._ncsa_amber else "modern"

        if self._ncsa_amber:
            self._font = RF_NCSA
            self._mono = MONO_NCSA
            self._body_sz = 32
            self._tbl_sz = 32
            self._h1_sz = 32
            self._h2_sz = 32
        else:
            self._font = RF_TH if self._use_th_sarabun else RF
            self._mono = MONO
            self._body_sz = 30 if self._use_th_sarabun else 32
            self._tbl_sz = 26 if self._use_th_sarabun else 28
            self._h1_sz = 32
            self._h2_sz = 30

        self._head = doc[:doc.index("<w:body>") + len("<w:body>")]
        sects = re.findall(r"<w:sectPr[ >].*?</w:sectPr>", doc, re.S)
        self.content_w = CONTENT_W
        if sects:
            sect = sects[-1]
            # Preserve template margins if it's a custom TH Sarabun New template with wider printable area
            w_m = re.search(r'<w:pgSz[^>]*\bw:w="(\d+)"', sect)
            l_m = re.search(r'<w:pgMar[^>]*\bw:left="(\d+)"', sect)
            r_m = re.search(r'<w:pgMar[^>]*\bw:right="(\d+)"', sect)
            if (not self._ncsa_amber) and self._use_th_sarabun and w_m and l_m and r_m:
                self._sectpr = sect
                avail = int(w_m.group(1)) - int(l_m.group(1)) - int(r_m.group(1))
                self.content_w = max(8600, min(9750, avail - 180))
            elif "<w:pgMar " in sect:
                self._sectpr = re.sub(r"<w:pgMar [^>]*/>", PGMAR, sect)
            else:
                self._sectpr = sect
        else:
            self._sectpr = f"<w:sectPr>{PGMAR}</w:sectPr>"

        self.img_w = int(self.content_w * 635)  # 1 twip = 635 EMU
        # drop the template's body images (relationships + media) so they do not bloat the output
        self._drop = set()
        for m in re.finditer(r'<Relationship [^>]*Type="' + re.escape(IMG_REL) + r'"[^>]*/>', self._rels):
            tgt = re.search(r'Target="([^"]+)"', m.group(0)).group(1)
            if "word/" + tgt not in keep:
                self._drop.add("word/" + tgt)
        self._rels = re.sub(r'<Relationship [^>]*Type="' + re.escape(IMG_REL) + r'"[^>]*/>', "", self._rels)
        self.blocks, self._images = [], []
        existing_rids = [int(x) for x in re.findall(r'Id="rId(\d+)"', self._rels)]
        self._rid = max([900] + existing_rids) + 1 if existing_rids else 900
        self._did = 900
        self.fig_numbering, self._fig = fig_numbering, 0
        self._tbl = 0
        self._dots_rid = None
        self._temp_assets = []
        self._ncsa_line = 380
        self._ncsa_line_rule = "exact"

    def _register_image(self, image_path, prefix="rpt_fig"):
        n = len(self._images) + 1
        rid, did = f"rId{self._rid}", self._did
        self._rid += 1
        self._did += 1
        ext = os.path.splitext(image_path)[1].lower() or ".png"
        arc = f"{prefix}{n}{ext}"
        self._images.append((arc, os.path.abspath(image_path), rid))
        return arc, rid, did, n

    def _inline_drawing_xml(self, rid, did, name, cx, cy):
        A = "http://schemas.openxmlformats.org/drawingml/2006/main"
        return (
            f'<w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{cx}" cy="{cy}"/>'
            f'<wp:effectExtent l="0" t="0" r="0" b="0"/><wp:docPr id="{did}" name="{_esc(name)}"/>'
            f'<wp:cNvGraphicFramePr><a:graphicFrameLocks xmlns:a="{A}" noChangeAspect="1"/></wp:cNvGraphicFramePr>'
            f'<a:graphic xmlns:a="{A}"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
            f'<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr>'
            f'<pic:cNvPr id="{did}" name="{_esc(name)}"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill>'
            f'<a:blip r:embed="{rid}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr>'
            f'<a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm><a:prstGeom prst="rect">'
            f'<a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing>'
        )

    # ---------------- text ----------------
    def _clean(self, text):
        s = str(text if text is not None else "")
        # Layout-aware tightening (thai-clear-technical-writing Rule #7):
        # remove stray manual soft line breaks so prose flows naturally within its frame.
        s = re.sub(r"[\r\n\x0b\u2028\u2029]+", " ", s)
        if self._ncsa_amber:
            # Strict NCSA house rule: zero em-dashes, zero internal platform jargon, zero blank CJK holes in TH SarabunPSK
            s = s.replace("—", " - ").replace("–", "-")
            s = re.sub(r"ภายใต้ภารกิจ\s*(?:ARTEX\s+|Assessment\s+)?Task\s*#\d+", "ตามการแจ้งเหตุและขอบเขตการตรวจสอบ", s, flags=re.IGNORECASE)
            s = re.sub(r"ภารกิจ\s*(?:ARTEX\s+|Assessment\s+)?Task\s*#\d+", "การตรวจสอบครั้งนี้", s, flags=re.IGNORECASE)
            s = re.sub(r"\s*\(\s*(?:(?:ARTEX|Assessment)(?:\s+Task\s*#\d+)?|Task\s*#\d+|Finding\s*(?:ID|#)\s*:?\s*\d+|Control\s+Plane)\s*\)", "", s, flags=re.IGNORECASE)
            s = re.sub(r"\b(?:ARTEX|Assessment)\s+Task\s*#\d+\b", "การตรวจสอบครั้งนี้", s, flags=re.IGNORECASE)
            s = re.sub(r"\bTask\s*#\d+\b", "การตรวจสอบครั้งนี้", s, flags=re.IGNORECASE)
            s = re.sub(r"ในโหมด\s*TestOnly\b", "เพิ่มเติมเชิงลึก", s, flags=re.IGNORECASE)
            s = re.sub(r"\bOSiint\b", "OSINT", s, flags=re.IGNORECASE)
            # Strip redundant bilingual severity parentheses when Thai already states severity clearly
            s = re.sub(r"(ระดับสูงมาก)\s*\(\s*Critical(?:\s*/\s*High(?:\s+Risk)?)?\s*\)", r"\1", s, flags=re.IGNORECASE)
            s = re.sub(r"(ระดับสูง)\s*\(\s*High(?:\s+Risk)?\s*\)", r"\1", s, flags=re.IGNORECASE)
            s = re.sub(r"(ระดับปานกลาง)\s*\(\s*Medium(?:\s+Risk)?\s*\)", r"\1", s, flags=re.IGNORECASE)
            s = re.sub(r"(ระดับต่ำ)\s*\(\s*Low(?:\s+Risk)?\s*\)", r"\1", s, flags=re.IGNORECASE)
            if _CJK_RUN_RE.search(s):
                _cjk_map = {
                    "候选": "Candidate",
                    "确认": "ยืนยันแล้ว",
                    "漏洞": "ช่องโหว่",
                    "主机": "โฮสต์",
                    "端口": "พอร์ต",
                    "攻击者": "ผู้โจมตี",
                    "服务器": "เซิร์ฟเวอร์",
                    "防火墙": "ไฟร์วอลล์",
                    "证据": "หลักฐาน",
                    "可能": "อาจเป็นไปได้",
                    "意图": "วัตถุประสงค์",
                }
                for _ck, _th in _cjk_map.items():
                    if _ck in s:
                        s = s.replace(_ck, _th)
                if _CJK_RUN_RE.search(s):
                    import logging as _lg
                    _lg.getLogger("build_report").warning("Stripped stray CJK characters from report text")
                    s = _CJK_RUN_RE.sub("", s)
            s = _fix_thai_latin_spacing(s)
        s = re.sub(r"  +", " ", s)
        return s

    def _estimate_expand_pt_for_line(self, text, target_chars=60.5, min_pt=0.0, max_pt=0.55):
        """Compute gentle expand spacing (pt) calibrated against approved TH SarabunPSK 16pt split lines."""
        s = re.sub(r"\s+", " ", str(text or "")).strip()
        vis_len = sum(
            0.0 if (0x0E31 <= ord(ch) <= 0x0E3A or 0x0E47 <= ord(ch) <= 0x0E4E)
            else (0.72 if ord(ch) < 128 else 0.96)
            for ch in s
        )
        if 45.0 <= vis_len < target_chars:
            gap = target_chars - vis_len
            return min(max_pt, max(min_pt, round(gap * 0.065, 2)))
        return 0.0

    def title(self, text):
        t = self._clean(text)
        if self._ncsa_amber:
            self.blocks.append(_p(_run(t, b=True, sz=32, color="000000", font=self._font),
                                  jc="", before=0, after=0, sz=32, font=self._font,
                                  line=self._ncsa_line, line_rule=self._ncsa_line_rule))
            return
        self.blocks.append(_p(_run(t, b=True, sz=self._h1_sz, font=self._font),
                              jc="left", before=0, after=20, sz=self._h1_sz, font=self._font, line=276))

    def date(self, text):
        t = self._clean(text)
        if self._ncsa_amber:
            self.blocks.append(_p(_run(t, sz=32, color="000000", font=self._font),
                                  jc="", before=0, after=120, sz=32, font=self._font,
                                  line=self._ncsa_line, line_rule=self._ncsa_line_rule))
            return
        self.blocks.append(_p(_run(t, sz=self._body_sz, color="333333", font=self._font),
                              jc="left", before=0, after=160, sz=self._body_sz, font=self._font, line=260))

    def heading(self, text, new_page=False):
        t = self._clean(text)
        if self.fig_numbering == "per_section":
            self._fig = 0
        if self._ncsa_amber:
            self.blocks.append(_p(
                _run(t, b=True, sz=32, color="000000", font=self._font),
                jc="", before=160, after=40, keep=True, pbb=new_page, sz=32, font=self._font,
                line=self._ncsa_line, line_rule=self._ncsa_line_rule,
            ))
            return
        self.blocks.append(_p(
            _run(t, b=True, sz=self._h1_sz, color="111111", font=self._font),
            jc="left", before=200, after=60, keep=True, pbb=new_page, sz=self._h1_sz, font=self._font, line=276,
        ))

    def sub(self, text, new_page=False, indent_left=0):
        t = self._clean(text)
        if self.fig_numbering == "per_section":
            self._fig = 0
        if self._ncsa_amber:
            ind = f'<w:ind w:left="{int(indent_left)}"/>' if indent_left else ""
            self.blocks.append(_p(
                _run(t, b=True, sz=32, color="000000", font=self._font),
                jc="", before=100, after=20, ind=ind, keep=True, pbb=new_page, sz=32, font=self._font,
                line=self._ncsa_line, line_rule=self._ncsa_line_rule,
            ))
            return
        self.blocks.append(_p(
            _run(t, b=True, sz=self._h2_sz, color="1F2937", font=self._font),
            jc="left", before=140, after=40, keep=True, pbb=new_page, sz=self._h2_sz, font=self._font, line=264,
        ))

    def plain(self, text, tab=True, spacing_pt=0.0, after=0, keep=False):
        t = self._clean(text)
        if self._ncsa_amber:
            sp = _clamp_spacing_pt(spacing_pt)
            self.blocks.append(_p(
                _run(t, sz=32, color="000000", tab=tab, font=self._font, spacing_pt=sp),
                jc="thaiDistribute", before=0, after=after, keep=keep, sz=32, font=self._font,
                line=self._ncsa_line, line_rule=self._ncsa_line_rule,
            ))
            return
        ind = '<w:ind w:firstLine="510"/>' if tab else ""
        sp = _clamp_spacing_pt(spacing_pt)
        self.blocks.append(_p(
            _run(t, sz=self._body_sz, font=self._font, spacing_pt=sp),
            jc="both", before=40, after=40, ind=ind, keep=keep, sz=self._body_sz, font=self._font, line=276,
        ))

    def lead(self, label, text, spacing_pt=0.0):
        lbl = self._clean(label).rstrip() + " "
        t = self._clean(text)
        if self._ncsa_amber:
            sp = _clamp_spacing_pt(spacing_pt)
            self.blocks.append(_p(
                _run(lbl, b=True, sz=32, color="000000", tab=True, font=self._font, spacing_pt=sp)
                + _run(t, sz=32, color="000000", font=self._font, spacing_pt=sp),
                jc="thaiDistribute", before=0, after=0, sz=32, font=self._font,
                line=self._ncsa_line, line_rule=self._ncsa_line_rule,
            ))
            return
        sp = _clamp_spacing_pt(spacing_pt)
        self.blocks.append(_p(
            _run(lbl, b=True, sz=self._body_sz, font=self._font, spacing_pt=sp)
            + _run(t, sz=self._body_sz, font=self._font, spacing_pt=sp),
            jc="both", before=40, after=40, ind='<w:ind w:firstLine="510"/>', sz=self._body_sz, font=self._font,
        ))

    def bullet(self, text, spacing_pt=0.0):
        clean_txt = re.sub(r"^[▪•\-\*]\s*", "", self._clean(text)).strip()
        if self._ncsa_amber:
            sp = _clamp_spacing_pt(spacing_pt)
            jc_val = "left" if len(clean_txt) < 70 else "thaiDistribute"
            self.blocks.append(_p(
                _run("•  " + clean_txt, sz=32, color="000000", tab=False, font=self._font, spacing_pt=sp),
                jc=jc_val, before=0, after=0, ind='<w:ind w:left="851" w:hanging="284"/>',
                sz=32, font=self._font, line=self._ncsa_line, line_rule=self._ncsa_line_rule,
            ))
            return
        sp = _clamp_spacing_pt(spacing_pt)
        tabs = '<w:tabs><w:tab w:pos="624" w:val="left"/></w:tabs>'
        ind = '<w:ind w:left="624" w:hanging="274"/>'
        runs = (
            _run("▪", sz=max(22, self._body_sz - 6), color="374151", font=self._font)
            + _run(clean_txt, tab=True, sz=self._body_sz, font=self._font, spacing_pt=sp)
        )
        self.blocks.append(_p(
            runs, jc="both", before=36, after=24, ind=ind, tabs=tabs, sz=self._body_sz, font=self._font, line=270,
        ))

    def dash(self, text, cont=None, spacing_pt=0.0, cont_spacing_pt=0.0, after=0):
        clean_txt = re.sub(r"^[\-–•]\s*", "", self._clean(text)).strip()
        if self._ncsa_amber:
            sp1 = _clamp_spacing_pt(spacing_pt)
            if cont is not None:
                cont_clean = self._clean(cont).strip()
                vis1 = sum(0.0 if (0x0E31 <= ord(ch) <= 0x0E3A or 0x0E47 <= ord(ch) <= 0x0E4E) else (0.72 if ord(ch) < 128 else 0.96) for ch in clean_txt)
                # Only split into 2 separate paragraphs when line 1 fills near the right margin;
                # otherwise merge seamlessly so Word flows flush to the right margin!
                if vis1 >= 46.0:
                    if sp1 == 0.0:
                        sp1 = self._estimate_expand_pt_for_line(clean_txt, target_chars=60.0, max_pt=0.45)
                    sp2 = _clamp_spacing_pt(cont_spacing_pt)
                    self.blocks.append(_p(
                        _run("-", sz=32, color="000000", font=self._font)
                        + _run(clean_txt, sz=32, color="000000", tab=True, font=self._font, spacing_pt=sp1),
                        jc="thaiDistribute", before=0, after=0, keep=True,
                        ind='<w:ind w:left="851" w:hanging="142"/>',
                        sz=32, font=self._font, line=self._ncsa_line, line_rule=self._ncsa_line_rule,
                    ))
                    self.blocks.append(_p(
                        _run(cont_clean, sz=32, color="000000", font=self._font, spacing_pt=sp2),
                        jc="thaiDistribute", before=0, after=after,
                        sz=32, font=self._font, line=self._ncsa_line, line_rule=self._ncsa_line_rule,
                    ))
                    return
                clean_txt = (clean_txt + " " + cont_clean).strip()
            jc_val = "left" if len(clean_txt) < 68 else "thaiDistribute"
            self.blocks.append(_p(
                _run("- " + clean_txt, sz=32, color="000000", tab=False, font=self._font, spacing_pt=sp1),
                jc=jc_val, before=0, after=after, ind='<w:ind w:firstLine="709"/>',
                sz=32, font=self._font, line=self._ncsa_line, line_rule=self._ncsa_line_rule,
            ))
            return
        tabs = '<w:tabs><w:tab w:pos="624" w:val="left"/></w:tabs>'
        ind = '<w:ind w:left="624" w:hanging="274"/>'
        runs = (
            _run("–", sz=self._body_sz, color="374151", font=self._font)
            + _run(clean_txt, tab=True, sz=self._body_sz, font=self._font)
        )
        self.blocks.append(_p(
            runs, jc="both", before=30, after=20, ind=ind, tabs=tabs, sz=self._body_sz, font=self._font, line=270,
        ))

    def numbered(self, n, text, cont=None, spacing_pt=0.0, cont_spacing_pt=0.0, after=0):
        clean_txt = self._clean(text).strip()
        if self._ncsa_amber:
            sp1 = _clamp_spacing_pt(spacing_pt)
            if cont is not None:
                cont_clean = self._clean(cont).strip()
                vis1 = sum(0.0 if (0x0E31 <= ord(ch) <= 0x0E3A or 0x0E47 <= ord(ch) <= 0x0E4E) else (0.72 if ord(ch) < 128 else 0.96) for ch in clean_txt)
                if vis1 >= 48.0:
                    if sp1 == 0.0:
                        sp1 = self._estimate_expand_pt_for_line(clean_txt, target_chars=60.5, max_pt=0.55)
                    sp2 = _clamp_spacing_pt(cont_spacing_pt)
                    self.blocks.append(_p(
                        _run(f"{n})", sz=32, color="000000", font=self._font)
                        + _run(clean_txt, sz=32, color="000000", tab=True, font=self._font, spacing_pt=sp1),
                        jc="thaiDistribute", before=0, after=0, keep=True,
                        ind='<w:ind w:left="1077" w:hanging="357"/>',
                        sz=32, font=self._font, line=self._ncsa_line, line_rule=self._ncsa_line_rule,
                    ))
                    self.blocks.append(_p(
                        _run(cont_clean, sz=32, color="000000", font=self._font, spacing_pt=sp2),
                        jc="thaiDistribute", before=0, after=after,
                        sz=32, font=self._font, line=self._ncsa_line, line_rule=self._ncsa_line_rule,
                    ))
                    return
                clean_txt = (clean_txt + " " + cont_clean).strip()
            self.blocks.append(_p(
                _run(f"{n})", sz=32, color="000000", font=self._font)
                + _run(clean_txt, sz=32, color="000000", tab=True, font=self._font, spacing_pt=sp1),
                jc="thaiDistribute", before=0, after=after,
                ind='<w:ind w:left="1077" w:hanging="357"/>',
                sz=32, font=self._font, line=self._ncsa_line, line_rule=self._ncsa_line_rule,
            ))
            return
        tabs = '<w:tabs><w:tab w:pos="624" w:val="left"/></w:tabs>'
        ind = '<w:ind w:left="624" w:hanging="274"/>'
        runs = (
            _run(f"{n})", b=True, sz=self._body_sz, font=self._font)
            + _run(clean_txt, tab=True, sz=self._body_sz, font=self._font)
        )
        self.blocks.append(_p(
            runs, jc="both", before=36, after=24, ind=ind, tabs=tabs, sz=self._body_sz, font=self._font, line=270,
        ))

    def status(self, value):
        v = self._clean(value)
        if self._ncsa_amber:
            self.blocks.append(_p(
                _run("สถานะ: ", b=True, sz=32, color="000000", font=self._font)
                + _run(v, sz=32, color="000000", font=self._font),
                jc="both", before=20, after=60, sz=32, font=self._font,
                line=self._ncsa_line, line_rule=self._ncsa_line_rule,
            ))
            return
        self.blocks.append(_p(
            _run("สถานะ: ", b=True, sz=self._body_sz, font=self._font)
            + _run(v, sz=self._body_sz, font=self._font),
            jc="left", before=20, after=60, sz=self._body_sz, font=self._font,
        ))

    def callout(self, text, label="หมายเหตุ: ", fill="FAF9F0", accent="D97706", spacing_pt=0.0):
        """Warm shaded note/callout box (modern) or NCSA bold label + indented thaiDistribute paragraph (ncsa_amber)."""
        clean = self._clean(text).strip()
        eff_label = self._clean(label or "")
        # Avoid double labels like "หมายเหตุ: ข้อสังเกต:" or "หมายเหตุ: ข้อจำกัด:"
        m_pre = re.match(r"^(หมายเหตุ|ข้อสังเกตสำคัญ|ข้อสังเกต|ข้อจำกัด|ข้อแนะนำ|คำเตือน|Note)\s*[:：]\s*", clean)
        if m_pre:
            eff_label = m_pre.group(1) + ": "
            clean = clean[m_pre.end():].strip()
        if self._ncsa_amber:
            lbl_final = eff_label or "หมายเหตุ: "
            sp = _clamp_spacing_pt(spacing_pt)
            self.blocks.append(_p(_run(lbl_final, b=True, sz=32, color="000000", font=self._font),
                                  jc="", before=120, after=0, keep=True, sz=32, font=self._font,
                                  line=self._ncsa_line, line_rule=self._ncsa_line_rule))
            self.blocks.append(_p(_run(clean, sz=32, color="000000", font=self._font, spacing_pt=sp),
                                  jc="thaiDistribute", before=0, after=140, ind='<w:ind w:firstLine="720"/>',
                                  sz=32, font=self._font, line=self._ncsa_line, line_rule=self._ncsa_line_rule))
            return
        w = self.content_w
        bdr = (
            f'<w:top w:val="single" w:sz="4" w:space="0" w:color="D4D4D8"/>'
            f'<w:left w:val="single" w:sz="18" w:space="0" w:color="{accent}"/>'
            f'<w:bottom w:val="single" w:sz="4" w:space="0" w:color="D4D4D8"/>'
            f'<w:right w:val="single" w:sz="4" w:space="0" w:color="D4D4D8"/>'
        )
        sp = _clamp_spacing_pt(spacing_pt)
        runs = (
            (_run(eff_label, b=True, sz=self._tbl_sz, color="111111", font=self._font, spacing_pt=sp) if eff_label else "")
            + _run(clean, sz=self._tbl_sz, color="1F2937", font=self._font, spacing_pt=sp)
        )
        inner_p = _p(runs, jc="both", before=30, after=30, sz=self._tbl_sz, font=self._font, line=260)
        tbl = (
            f'<w:tbl><w:tblPr><w:tblW w:w="{w}" w:type="dxa"/><w:jc w:val="center"/>'
            f'<w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="60" w:type="dxa"/>'
            f'<w:left w:w="140" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:right w:w="120" w:type="dxa"/>'
            f'</w:tblCellMar><w:tblLook w:val="04A0"/></w:tblPr><w:tblGrid><w:gridCol w:w="{w}"/></w:tblGrid>'
            f'<w:tr><w:trPr><w:cantSplit/></w:trPr><w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>'
            f'<w:tcBorders>{bdr}</w:tcBorders><w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>'
            f'<w:vAlign w:val="center"/></w:tcPr>{inner_p}</w:tc></w:tr></w:tbl>'
        )
        self.blocks.append(tbl + _p("", jc="", before=0, after=60, sz=16, font=self._font))

    def note(self, text, spacing_pt=0.0):
        self.callout(text, label="หมายเหตุ: ", spacing_pt=spacing_pt)

    def signature(self, date_text, unit="ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ"):
        u = self._clean(unit)
        d = re.sub(r"^วันที่จัดทำรายงาน\s*", "", self._clean(date_text)).strip()
        if self._ncsa_amber:
            self.blocks.append(_p(_run(u, sz=32, color="000000", font=self._font),
                                  jc="right", before=120, after=0, sz=32, font=self._font,
                                  line=self._ncsa_line, line_rule=self._ncsa_line_rule))
            self.blocks.append(_p(_run(d, sz=32, color="000000", font=self._font),
                                  jc="right", before=0, after=0, sz=32, font=self._font,
                                  line=self._ncsa_line, line_rule=self._ncsa_line_rule))
            return
        self.blocks.append(_p("", jc="", before=120, after=0, sz=20, font=self._font))
        self.blocks.append(_p(_run(u, sz=self._body_sz, font=self._font),
                              jc="right", before=40, after=0, sz=self._body_sz, font=self._font))
        self.blocks.append(_p(_run(d, sz=self._body_sz, font=self._font),
                              jc="right", before=0, after=40, sz=self._body_sz, font=self._font))

    def spacer(self):
        self.blocks.append(_p("", jc="", before=0, after=40, sz=18, font=self._font))

    def page_break(self):
        self.blocks.append('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')

    def _ensure_dots_image(self):
        if self._dots_rid:
            return self._dots_rid
        try:
            from diagram_renderer import ensure_traffic_dots_png
            dots_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_assets_dots.png")
            ensure_traffic_dots_png(dots_path)
            _, rid, _, _ = self._register_image(dots_path, prefix="ui_dots")
            self._dots_rid = rid
            return rid
        except Exception:
            return None

    def _ncsa_code_frame(self, lines, title="", caption="", sz=18):
        """Official NCSA light-grey monospace evidence frame (F7F7F7 fill, BFBFBF 0.5pt border, Courier New 9pt)."""
        rendered_lines = []
        if title and str(title).strip() and str(title).strip() not in ("Code / Command Output", "Command / Evidence Snippet", "หลักฐานโค้ด / คำสั่ง (Code & Command Evidence)"):
            rendered_lines.append("# " + self._clean(title).strip())
        for item in (lines or []):
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                rendered_lines.append(f"{str(item[0]):>3s} | {self._clean(item[1])}")
            else:
                rendered_lines.append(self._clean(item))
        if not rendered_lines:
            rendered_lines = [" "]
        paras = "".join(
            _p(_run(ln if ln.strip() else " ", sz=sz, color="333333", font=self._mono),
               jc="left", before=0, after=0, ind='<w:ind w:left="120"/>', sz=sz, font=self._mono, line=240)
            for ln in rendered_lines
        )
        self.blocks.append(self._frame(paras, border="BFBFBF", bsz=4, fill="F7F7F7", height=None))
        if caption:
            return self._caption(caption)
        self.blocks.append(_p("", jc="", before=0, after=0, sz=32, font=self._font, line=240))
        return None

    def code_card(self, title, lines, source="", caption="", sz=18):
        """macOS terminal-style Code Evidence Card (modern) or NCSA light-grey code frame (ncsa_amber)."""
        if self._ncsa_amber:
            return self._ncsa_code_frame(lines, title=title, caption=caption, sz=sz)
        w = self.content_w
        gutter_w = 500
        code_w = w - gutter_w
        dots_rid = self._ensure_dots_image()
        dots_xml = ""
        if dots_rid:
            did = self._did
            self._did += 1
            # 108x24 px @ ~1.35 cm wide = 486000 x 108000 EMU
            dots_xml = f'<w:r><w:rPr><w:noProof/></w:rPr>{self._inline_drawing_xml(dots_rid, did, "dots", 460000, 102000)}</w:r>'

        src_label = str(source or "").strip()
        right_tab = f'<w:tabs><w:tab w:pos="{code_w - 160}" w:val="right"/></w:tabs>'
        hdr_runs = (
            dots_xml
            + _run("  " + str(title or "evidence_snippet").strip(), b=True, sz=19, color="111827", font=MONO)
            + (_run(src_label, tab=True, sz=20, color="6B7280", font=self._font) if src_label else "")
        )
        hdr_p = _p(hdr_runs, jc="left", before=20, after=20, tabs=right_tab, sz=19, font=MONO, line=260)

        outer_bdr = "".join(
            f'<w:{s} w:val="single" w:sz="14" w:space="0" w:color="1E293B"/>'
            for s in ("top", "left", "bottom", "right")
        ) + '<w:insideH w:val="nil"/><w:insideV w:val="nil"/>'

        hdr_bdr = (
            '<w:top w:val="nil"/><w:left w:val="nil"/>'
            '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/><w:right w:val="nil"/>'
        )
        rows_xml = [
            f'<w:tbl><w:tblPr><w:tblW w:w="{w}" w:type="dxa"/><w:jc w:val="center"/>'
            f'<w:tblBorders>{outer_bdr}</w:tblBorders><w:tblLayout w:type="fixed"/>'
            f'<w:tblCellMar><w:top w:w="24" w:type="dxa"/><w:left w:w="80" w:type="dxa"/>'
            f'<w:bottom w:w="24" w:type="dxa"/><w:right w:w="80" w:type="dxa"/></w:tblCellMar>'
            f'<w:tblLook w:val="04A0"/></w:tblPr>'
            f'<w:tblGrid><w:gridCol w:w="{gutter_w}"/><w:gridCol w:w="{code_w}"/></w:tblGrid>',
            f'<w:tr><w:trPr><w:cantSplit/><w:trHeight w:val="340" w:hRule="atLeast"/></w:trPr>'
            f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/><w:gridSpan w:val="2"/>'
            f'<w:tcBorders>{hdr_bdr}</w:tcBorders>'
            f'<w:shd w:val="clear" w:color="auto" w:fill="F1F5F9"/><w:vAlign w:val="center"/></w:tcPr>'
            f'{hdr_p}</w:tc></w:tr>',
        ]

        norm_entries = []
        for idx, item in enumerate(lines or [], 1):
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                ln_no, code_txt = str(item[0]), str(item[1])
            else:
                s_it = str(item)
                m_ln = re.match(r"^\s*(\d{1,4})\s*[|:\t]\s?(.*)$", s_it)
                if m_ln:
                    ln_no, code_txt = m_ln.group(1), m_ln.group(2)
                else:
                    ln_no, code_txt = str(idx), s_it
            norm_entries.append((ln_no, code_txt))

        if not norm_entries:
            norm_entries = [("1", "# (ไม่มีบรรทัดโค้ด)")]

        gutter_bdr = (
            '<w:top w:val="nil"/><w:left w:val="nil"/><w:bottom w:val="nil"/>'
            '<w:right w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        )
        nil_bdr = '<w:top w:val="nil"/><w:left w:val="nil"/><w:bottom w:val="nil"/><w:right w:val="nil"/>'

        for ln_no, code_txt in norm_entries:
            is_comment = code_txt.lstrip().startswith(("#", "//", "--"))
            code_color = "475569" if is_comment else "0F172A"
            p_num = _p(
                _run(ln_no, sz=max(16, sz - 2), color="64748B", font=MONO),
                jc="right", before=10, after=10, sz=max(16, sz - 2), font=MONO, line=230,
            )
            p_code = _p(
                _run(code_txt if code_txt else " ", sz=sz, color=code_color, font=MONO),
                jc="left", before=10, after=10, sz=sz, font=MONO, line=230,
            )
            rows_xml.append(
                f'<w:tr><w:trPr><w:cantSplit/></w:trPr>'
                f'<w:tc><w:tcPr><w:tcW w:w="{gutter_w}" w:type="dxa"/><w:tcBorders>{gutter_bdr}</w:tcBorders>'
                f'<w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/><w:vAlign w:val="top"/></w:tcPr>{p_num}</w:tc>'
                f'<w:tc><w:tcPr><w:tcW w:w="{code_w}" w:type="dxa"/><w:tcBorders>{nil_bdr}</w:tcBorders>'
                f'<w:shd w:val="clear" w:color="auto" w:fill="FFFFFF"/><w:vAlign w:val="top"/></w:tcPr>{p_code}</w:tc>'
                f'</w:tr>'
            )

        rows_xml.append("</w:tbl>")
        self.blocks.append("".join(rows_xml))
        if caption:
            return self._caption(caption)
        self.blocks.append(_p("", jc="", before=0, after=60, sz=16, font=self._font))
        return None

    def code_block(self, lines, sz=18, title="", caption=""):
        """Monospace evidence box: NCSA grey frame in ncsa_amber mode, macOS code_card in modern mode."""
        if self._ncsa_amber:
            return self._ncsa_code_frame(lines, title=title, caption=caption, sz=sz)
        if title or caption:
            return self.code_card(title or "Code / Command Output", lines, caption=caption, sz=sz)
        return self.code_card("Command / Evidence Snippet", lines, caption="", sz=sz)

    # ---------------- figures & diagrams ----------------
    def _frame(self, inner, border="CBD5E1", bsz=6, fill=None, height=3000):
        w = self.content_w
        bd = "".join((f'<w:{s} w:val="single" w:sz="{bsz}" w:space="0" w:color="{border}"/>' if border
                      else f'<w:{s} w:val="nil"/>') for s in ("top", "left", "bottom", "right"))
        shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>' if fill else ""
        h = f'<w:trHeight w:val="{height}" w:hRule="atLeast"/>' if height else ""
        return (f'<w:tbl><w:tblPr><w:tblW w:w="{w}" w:type="dxa"/><w:jc w:val="center"/>'
                f'<w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="60" w:type="dxa"/>'
                f'<w:left w:w="60" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:right w:w="60" w:type="dxa"/>'
                f'</w:tblCellMar><w:tblLook w:val="04A0"/></w:tblPr><w:tblGrid><w:gridCol w:w="{w}"/>'
                f'</w:tblGrid><w:tr><w:trPr><w:cantSplit/>{h}<w:jc w:val="center"/></w:trPr><w:tc><w:tcPr>'
                f'<w:tcW w:w="{w}" w:type="dxa"/><w:tcBorders>{bd}</w:tcBorders>{shd}'
                f'<w:vAlign w:val="center"/></w:tcPr>{inner}</w:tc></w:tr></w:tbl>')

    def _caption(self, text):
        self._fig += 1
        clean_cap = re.sub(r"^รูป(?:ภาพ)?ที่\s*\d+\s*[:\-]?\s*", "", self._clean(text)).strip()
        if self._ncsa_amber:
            # Whole caption line bold, 16pt TH SarabunPSK per ncsa-tlp-report/SKILL.md
            full = f"รูปภาพที่ {self._fig}" + ((" " + clean_cap) if clean_cap else "")
            self.blocks.append(_p(
                _run(full, b=True, sz=32, color="000000", font=self._font),
                jc="center", before=40, after=120, sz=32, font=self._font, line=340, line_rule="exact",
            ))
            return self._fig
        cap_sz = max(24, self._body_sz - 4)
        self.blocks.append(_p(
            _run(f"รูปภาพที่ {self._fig}", b=True, sz=cap_sz, font=self._font)
            + _run((" " + clean_cap) if clean_cap else "", sz=cap_sz, font=self._font),
            jc="center", before=44, after=110, sz=cap_sz, font=self._font, line=250,
        ))
        return self._fig

    def _table_caption(self, text):
        self._tbl += 1
        cap_sz = max(24, self._body_sz - 4)
        clean_cap = re.sub(r"^ตารางที่\s*\d+\s*[:\-]?\s*", "", self._clean(text)).strip()
        self.blocks.append(_p(
            _run(f"ตารางที่ {self._tbl}", b=True, sz=cap_sz, font=self._font)
            + _run((" " + clean_cap) if clean_cap else "", sz=cap_sz, font=self._font),
            jc="center", before=36, after=100, sz=cap_sz, font=self._font, line=250,
        ))
        return self._tbl

    def figure(self, image_path, caption, width_cm=None, border=True):
        """inline image full content width (or width_cm) in a framed cell, caption below. Returns figure number."""
        _, rid, did, n = self._register_image(image_path, prefix="rpt_fig")
        w, h = _read_image_dims(image_path)
        cx = int(width_cm * 360000) if width_cm else (IMG_W if self._ncsa_amber else (self.img_w - (120 * 635 if border else 0)))
        cy = int(cx * h / max(1, w))
        if cy > IMG_MAX_H:
            cx, cy = int(cx * IMG_MAX_H / cy), IMG_MAX_H
        drawing = self._inline_drawing_xml(rid, did, f"figure{n}", cx, cy)
        cell = _p(f'<w:r><w:rPr><w:noProof/></w:rPr>{drawing}</w:r>', jc="center", keep=True, sz=32 if self._ncsa_amber else 20, font=self._font, line=240 if self._ncsa_amber else 276)
        b_col = ("808080" if self._ncsa_amber else "94A3B8") if border else None
        b_sz = 8 if self._ncsa_amber else 6
        self.blocks.append(self._frame(cell, border=b_col, bsz=b_sz, height=None))
        return self._caption(caption)

    def diagram(self, diagram_spec, caption="เส้นทางการโจมตีและความเชื่อมโยงของระบบที่สรุปจากหลักฐาน", out_png_path=None):
        """Render an Attack Path / Architecture diagram spec into high-DPI PNG and embed as a figure."""
        from diagram_renderer import render_attack_path_png
        if not out_png_path:
            import tempfile
            fd, out_png_path = tempfile.mkstemp(prefix="rpt_diag_", suffix=".png")
            os.close(fd)
            self._temp_assets.append(out_png_path)
        render_attack_path_png(diagram_spec or {}, out_png_path)
        if os.path.isfile(out_png_path) and os.path.getsize(out_png_path) > 500:
            return self.figure(out_png_path, caption, border=self._ncsa_amber)
        return self.placeholder(caption)

    def placeholder(self, caption, note="[ พื้นที่สำหรับแนบภาพหน้าจอ ]", height=2400):
        cell = _p(_run(self._clean(note), sz=self._tbl_sz, color="64748B", font=self._font), jc="center", keep=True, sz=self._tbl_sz, font=self._font)
        self.blocks.append(self._frame(cell, border="808080" if self._ncsa_amber else "CBD5E1", bsz=8 if self._ncsa_amber else 6, height=height))
        return self._caption(caption)

    # ---------------- tables ----------------
    def _ncsa_table_title(self, text, new_page=False):
        self._tbl += 1
        clean_cap = re.sub(r"^ตารางที่\s*\d+\s*[:\-]?\s*", "", self._clean(text)).strip()
        full = f"ตารางที่ {self._tbl}" + ((" " + clean_cap) if clean_cap else "")
        self.blocks.append(_p(
            _run(full, sz=32, color="000000", font=self._font),
            jc="", before=80 if not new_page else 0, after=40, keep=True, pbb=new_page,
            sz=32, font=self._font, line=340, line_rule="exact",
        ))
        return self._tbl

    def table(self, rows, widths=None, header=True, caption="", new_page=False, col_align=None, color_severity=False):
        """Data table: official NCSA grey-header 16pt table (with ตารางที่ N caption above) or modern color-badged table."""
        if not rows:
            return
        w_total = self.content_w
        if not widths:
            col_widths = _auto_table_widths(rows, w_total)
        else:
            col_widths = _rescale_widths(widths, w_total)

        if self._ncsa_amber:
            if caption:
                self._ncsa_table_title(caption, new_page=new_page)
            elif new_page:
                self.page_break()
            eff_align = _smart_col_align(rows, col_widths, explicit=col_align)
            bd = "".join(
                f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="A6A6A6"/>'
                for s in ("top", "left", "bottom", "right", "insideH", "insideV")
            )
            out = [
                f'<w:tbl><w:tblPr><w:tblW w:w="{w_total}" w:type="dxa"/><w:jc w:val="center"/>'
                f'<w:tblBorders>{bd}</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar>'
                f'<w:top w:w="55" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:bottom w:w="55" w:type="dxa"/>'
                f'<w:right w:w="100" w:type="dxa"/></w:tblCellMar><w:tblLook w:val="04A0"/></w:tblPr><w:tblGrid>'
                + "".join(f'<w:gridCol w:w="{cw}"/>' for cw in col_widths)
                + "</w:tblGrid>"
            ]
            ncol = len(col_widths)
            for i, row in enumerate(rows):
                hd = header and i == 0
                trpr = "<w:cantSplit/>" + ("<w:tblHeader/>" if hd else "")
                norm_row = list(row)
                if len(norm_row) < ncol:
                    norm_row.extend([""] * (ncol - len(norm_row)))
                elif len(norm_row) > ncol:
                    norm_row = norm_row[:ncol - 1] + [" ".join(str(x) for x in norm_row[ncol - 1:])]
                cells = ""
                for j, c in enumerate(norm_row):
                    c_str = _insert_url_break_hints(self._clean(c if c is not None else ""))
                    shd = '<w:shd w:val="clear" w:color="auto" w:fill="E7E6E6"/>' if hd else ""
                    txt_color = "000000"
                    is_bold = hd
                    if color_severity and not hd:
                        low = c_str.strip().lower()
                        if low in _SEVERITY_TEXT_COLORS:
                            txt_color = _SEVERITY_TEXT_COLORS[low]
                            is_bold = True
                    cell_p = _p(
                        _run(c_str, b=is_bold, sz=32, color=txt_color, font=self._font),
                        jc="center" if hd else eff_align[j], before=20, after=20, sz=32,
                        font=self._font, line=310, line_rule="exact",
                    )
                    cells += (
                        f'<w:tc><w:tcPr><w:tcW w:w="{col_widths[j]}" w:type="dxa"/>{shd}<w:vAlign w:val="center"/>'
                        f'</w:tcPr>{cell_p}</w:tc>'
                    )
                out.append(f'<w:tr><w:trPr>{trpr}<w:jc w:val="center"/></w:trPr>{cells}</w:tr>')
            out.append("</w:tbl>")
            self.blocks.append("".join(out) + _p("", jc="", before=0, after=0, sz=32, font=self._font, line=80, line_rule="exact"))
            return

        bd = "".join(
            f'<w:{s} w:val="single" w:sz="6" w:space="0" w:color="888888"/>'
            for s in ("top", "left", "bottom", "right", "insideH", "insideV")
        )
        out = [
            f'<w:tbl><w:tblPr><w:tblW w:w="{w_total}" w:type="dxa"/><w:jc w:val="center"/>'
            f'<w:tblBorders>{bd}</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar>'
            f'<w:top w:w="72" w:type="dxa"/><w:left w:w="108" w:type="dxa"/><w:bottom w:w="72" w:type="dxa"/>'
            f'<w:right w:w="108" w:type="dxa"/></w:tblCellMar><w:tblLook w:val="04A0"/></w:tblPr><w:tblGrid>'
            + "".join(f'<w:gridCol w:w="{cw}"/>' for cw in col_widths)
            + "</w:tblGrid>"
        ]
        ncol = len(col_widths)
        for i, row in enumerate(rows):
            hd = header and i == 0
            trpr = "<w:cantSplit/>" + ("<w:tblHeader/>" if hd else "")
            norm_row = list(row)
            if len(norm_row) < ncol:
                norm_row.extend([""] * (ncol - len(norm_row)))
            elif len(norm_row) > ncol:
                norm_row = norm_row[:ncol - 1] + [" ".join(str(x) for x in norm_row[ncol - 1:])]
            cells = ""
            for j, c in enumerate(norm_row):
                c_str = str(c if c is not None else "")
                sev = None if hd else _match_severity_badge(c_str)
                if hd:
                    fill_hex = "E8E8E8"
                    txt_color = "111111"
                    is_bold = True
                    align = "center"
                elif sev:
                    fill_hex, txt_color = sev
                    is_bold = True
                    align = "center"
                else:
                    fill_hex = "FAFAFC" if (i % 2 == 0) else "FFFFFF"
                    txt_color = "111111"
                    is_bold = False
                    # Center narrow index columns (e.g., "1", "2")
                    align = "center" if (col_widths[j] <= 950 and len(c_str.strip()) <= 6) else "left"
                shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{fill_hex}"/>'
                cell_p = _p(
                    _run(c_str, b=is_bold, sz=self._tbl_sz, color=txt_color, font=self._font),
                    jc=align, before=16, after=16, sz=self._tbl_sz, font=self._font, line=260,
                )
                cells += (
                    f'<w:tc><w:tcPr><w:tcW w:w="{col_widths[j]}" w:type="dxa"/>{shd}<w:vAlign w:val="center"/>'
                    f'</w:tcPr>{cell_p}</w:tc>'
                )
            out.append(f'<w:tr><w:trPr>{trpr}<w:jc w:val="center"/></w:trPr>{cells}</w:tr>')
        out.append("</w:tbl>")
        self.blocks.append("".join(out))
        if caption:
            self._table_caption(caption)
        else:
            self.blocks.append(_p("", jc="", before=0, after=70, sz=16, font=self._font))

    def hash_grid(self, items, caption=""):
        """4-column SHA256 inventory table: official NCSA grey-header table in ncsa_amber mode, borderless monospace in modern mode."""
        if not items:
            return
        pairs = []
        for it in items:
            if isinstance(it, (list, tuple)) and len(it) >= 2:
                pairs.append((str(it[0]), str(it[1])))
            elif isinstance(it, dict):
                pairs.append((str(it.get("file") or it.get("name") or "-"), str(it.get("sha256") or it.get("hash") or "-")))
        if not pairs:
            return
        half = (len(pairs) + 1) // 2
        if self._ncsa_amber:
            total_n = len(pairs)
            rows = [[
                f"ชื่อไฟล์ Script (1 - {half})",
                "SHA256 (16 อักขระแรก)",
                f"ชื่อไฟล์ Script ({half + 1} - {total_n})" if total_n > half else "ชื่อไฟล์ Script",
                "SHA256 (16 อักขระแรก)",
            ]]
            for r_idx in range(half):
                lp = pairs[r_idx]
                rp = pairs[r_idx + half] if (r_idx + half) < total_n else ("", "")
                lh = lp[1].rstrip("….")
                rh = rp[1].rstrip("….")
                rows.append([lp[0], lh, rp[0], rh])
            self.table(rows, [2280, 2255, 2280, 2256], header=True, caption=caption)
            return
        w_total = self.content_w
        w_name = int(w_total * 0.27)
        w_hash = (w_total - 2 * w_name) // 2
        col_w = [w_name, w_hash, w_name, w_total - 2 * w_name - w_hash]
        nil_bd = '<w:top w:val="nil"/><w:left w:val="nil"/><w:bottom w:val="nil"/><w:right w:val="nil"/>'
        out = [
            f'<w:tbl><w:tblPr><w:tblW w:w="{w_total}" w:type="dxa"/><w:jc w:val="center"/>'
            f'<w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="18" w:type="dxa"/><w:left w:w="60" w:type="dxa"/>'
            f'<w:bottom w:w="18" w:type="dxa"/><w:right w:w="60" w:type="dxa"/></w:tblCellMar>'
            f'<w:tblLook w:val="04A0"/></w:tblPr><w:tblGrid>'
            + "".join(f'<w:gridCol w:w="{cw}"/>' for cw in col_w)
            + "</w:tblGrid>"
        ]
        for r_idx in range(half):
            left_pair = pairs[r_idx]
            right_pair = pairs[r_idx + half] if (r_idx + half) < len(pairs) else ("", "")
            row_vals = [left_pair[0], left_pair[1], right_pair[0], right_pair[1]]
            cells = ""
            for j, val in enumerate(row_vals):
                color = "111827" if (j % 2 == 0) else "475569"
                cp = _p(_run(val, sz=17, color=color, font=MONO), jc="left", before=8, after=8, sz=17, font=MONO, line=230)
                cells += f'<w:tc><w:tcPr><w:tcW w:w="{col_w[j]}" w:type="dxa"/><w:tcBorders>{nil_bd}</w:tcBorders></w:tcPr>{cp}</w:tc>'
            out.append(f'<w:tr><w:trPr><w:cantSplit/></w:trPr>{cells}</w:tr>')
        out.append("</w:tbl>")
        self.blocks.append("".join(out))
        if caption:
            self._table_caption(caption)
        else:
            self.blocks.append(_p("", jc="", before=0, after=60, sz=16, font=self._font))

    # ---------------- save ----------------
    def save(self, out_path):
        doc = self._head + "".join(self.blocks) + self._sectpr + "</w:body></w:document>"
        rels = self._rels.replace("</Relationships>", "".join(
            f'<Relationship Id="{rid}" Type="{IMG_REL}" Target="media/{arc}"/>'
            for arc, _, rid in self._images) + "</Relationships>")
        ct_add = {os.path.splitext(a)[1][1:] for a, _, _ in self._images}
        tmp = out_path + ".tmpdir"
        shutil.rmtree(tmp, ignore_errors=True)
        with zipfile.ZipFile(self.template) as z:
            z.extractall(tmp)
        for n in self._drop:
            p = os.path.join(tmp, n)
            if os.path.exists(p):
                os.remove(p)
        doc = sanitize_ooxml_part(doc, "word/document.xml")
        open(os.path.join(tmp, "word/document.xml"), "w", encoding="utf-8").write(doc)
        open(os.path.join(tmp, "word/_rels/document.xml.rels"), "w", encoding="utf-8").write(rels)
        # Sanitize template header/footer XML parts (fixes missing wp:wrapNone, pPr order, trailing tbl in ftr/hdr)
        word_dir = os.path.join(tmp, "word")
        if os.path.isdir(word_dir):
            for fn in os.listdir(word_dir):
                if re.match(r"^(header|footer)\d*\.xml$", fn):
                    hp = os.path.join(word_dir, fn)
                    try:
                        raw_part = open(hp, encoding="utf-8").read()
                        fixed_part = sanitize_ooxml_part(raw_part, f"word/{fn}")
                        if fixed_part != raw_part:
                            open(hp, "w", encoding="utf-8").write(fixed_part)
                    except Exception:
                        pass
        os.makedirs(os.path.join(tmp, "word/media"), exist_ok=True)
        for arc, path, _ in self._images:
            shutil.copy(path, os.path.join(tmp, "word/media", arc))
        ctp = os.path.join(tmp, "[Content_Types].xml")
        ct = open(ctp, encoding="utf-8").read()
        for e in ct_add:
            if f'Extension="{e}"' not in ct:
                mime = "image/jpeg" if e in ("jpg", "jpeg") else f"image/{e}"
                ct = ct.replace("</Types>", f'<Default Extension="{e}" ContentType="{mime}"/></Types>')
        open(ctp, "w", encoding="utf-8").write(ct)
        if os.path.exists(out_path):
            os.remove(out_path)
        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
            for root, _, files in os.walk(tmp):
                for fn in files:
                    if fn == ".DS_Store":
                        continue
                    fp = os.path.join(root, fn)
                    z.write(fp, os.path.relpath(fp, tmp))
        shutil.rmtree(tmp)
        for tp in getattr(self, "_temp_assets", []):
            try:
                if os.path.exists(tp):
                    os.remove(tp)
            except Exception:
                pass
        self._temp_assets = []
        return out_path
