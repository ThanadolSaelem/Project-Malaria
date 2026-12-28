---
name: "ncsa-tlp-report"
description: "Build or revise Thai government cybersecurity reports (TLP:AMBER) for NCSA สกมช. ฝ่ายปฏิบัติการทางไซเบอร์ in the approved house format (A4, TH SarabunPSK 16pt, Thai-distributed body, framed 16 cm figures, grey-header tables, three top-level sections). Use for VA, OSINT, phishing, pentest, reverse-engineering or scan findings turned into a .docx, รายงาน TLP, รายงานราชการ, or edits to an existing report."
---

# NCSA TLP:AMBER Report (approved format)

Produces reports for ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ (NCSA/สกมช.) that match the edition the
reviewers approved: the template's header, footer, TLP:AMBER badges and embedded font are kept, and only
the body is generated or edited.

## Template (required)
Use the latest approved report .docx the user provides as the template. It carries the header text,
traffic-light TLP:AMBER logo, footer page number and TLP badge, margins and the embedded fonts. The body
font is TH SarabunPSK (standard on Thai government PCs; the preview machine may substitute it, but Word on
the user's PC shows it correctly). If no template is in the conversation, ask the user to attach one (an
older template.docx also works). Never modify the template itself.

## Workflow
1. Read the source material (notes, scan results, evidence list, referring letter).
2. Rewrite it in Thai official style (rules below); do not paste raw notes.
3. Decide: NEW report → step 4. EXISTING report the user already edited (pasted screenshots, own
   fixes) → never regenerate; edit it in place: unzip, run the docx skill's `scripts/merge_runs.py`,
   edit `word/document.xml`, rezip, validate with `--original`. Clone the paragraph XML already in the
   file so fonts and spacing match. This preserves the user's images and layout.
4. Write the builder below to the scratchpad as `build_report.py`, then build (keep to THREE top-level
   sections, see Standard section structure):
   ```python
   import sys; sys.path.insert(0, "<scratchpad>")
   from build_report import Report
   r = Report("<approved>.docx")             # fig_numbering="continuous" (default) or "per_section"
   r.title("[TLP:AMBER] รายงานผลการตรวจสอบ...") ; r.title("<ระบบ/โดเมน>")
   r.date("วันที่จัดทำรายงาน 17 ตุลาคม พ.ศ. 2569")
   r.heading("1. ขอบเขตและลักษณะการตรวจสอบ") ; r.sub("1.1 ที่มา") ; r.plain("...")
   r.sub("1.2 ขอบเขตและวัตถุประสงค์") ; r.bullet("...") ; r.lead("ข้อจำกัดของขอบเขต:", "...")
   r.heading("2. ผลการตรวจสอบ") ; r.sub("2.1 ภาพรวม...") ; r.sub("2.2 ...") ; r.plain("... ตามรูปภาพที่ 1")
   r.figure("shot.png", "คำบรรยาย") ; r.placeholder("คำบรรยาย")    # no image yet
   r.table([["รายการ","ผลการตรวจสอบ"],["...","..."]], [3200, 5871])   # header centred+grey; cells 1.5 line
   r.status("Tested (...)") ; r.sub("2.3 รายละเอียดช่องโหว่...") ; r.sub("2.4 หลักฐาน...", new_page=True)
   r.heading("3. บทสรุปและแนวทางแก้ไข") ; r.plain("...") ; r.bullet("...")
   r.note("รายงานฉบับนี้เป็นผลการตรวจสอบเบื้องต้น...") ; r.signature("17 ตุลาคม พ.ศ. 2569")
   r.save("/mnt/user-data/outputs/<ชื่อรายงาน>.docx")
   ```
5. Verify: run the docx skill's `scripts/office/validate.py`, convert with `scripts/office/soffice.py
   --headless --convert-to pdf`, render pages (pdftoppm) and look at the first page, every page with a
   figure or table, and the last page. Fix any figure orphaned from its caption or half-empty page.
   (If TH SarabunPSK is not installed on the render machine the preview substitutes a font; the .docx
   reference is still correct. Say so when delivering the PDF preview.)
6. Deliver .docx plus the PDF preview; say where placeholders still wait for screenshots.

## Standard section structure (exactly 3 top-level sections)
Every report uses three numbered top-level headings and nothing else at the top level. All investigative
content lives under section 2.
- **1. ขอบเขตและลักษณะการตรวจสอบ** — 1.1 ที่มา (referring request/letter: who asked, why, what was flagged);
  1.2 ขอบเขตและวัตถุประสงค์ (methods, tools, limits); 1.3 ข้อสังเกต (optional, e.g. classification or
  false-positive notes framed as unconfirmed when not yet verified).
- **2. ผลการตรวจสอบ** — everything investigative nests here: 2.1 ภาพรวม/เช็กลิสต์ (e.g. WSTG or OWASP
  summary table, or a sequence/flow overview); 2.2 ผลการทดสอบและหลักฐานรายหมวด (2.2.x per test/step);
  2.3 รายละเอียดช่องโหว่และคะแนนความเสี่ยง (2.3.x per finding: WSTG-ID, severity, OWASP risk, evidence,
  remediation); 2.4 หลักฐานภาพหน้าจอ/HTTP/log (2.4.x, appendix-style evidence). Not every report needs
  all four; keep the ones that fit and number them in order.
- **3. บทสรุปและแนวทางแก้ไข** — prose summary + bullet findings + prioritised recommendations, then the
  bold "หมายเหตุ:" note and the signature block.
Never create a section 4/5/6; appendix evidence goes under 2.4. When regrouping an older report, renumber
sub-headings (old "4.1" → "2.3.1") and fix every in-text cross-reference to match.

## Approved layout (measured from the approved file)
| Item | Value |
|---|---|
| Page | A4 portrait; margins top 1.98 cm, bottom 1.14 cm, left 3.00 cm, right 2.00 cm; header/footer 1.20 cm |
| Content width | 16.0 cm (9071 twips); default tab 1.27 cm |
| Font | TH SarabunPSK 16pt for everything in the body (rFonts ascii/hAnsi/cs = TH SarabunPSK, eastAsia = Sarabun): title, headings, text, captions, table cells |
| Title | 2 bold lines, LEFT aligned; date line normal, 11pt space after |
| Heading (1. 2. 3.) | bold, justified, 9pt before / 3pt after, keep with next |
| Sub-heading (2.1 / 2.2.1) | bold, justified, 5pt before / 2pt after, keep with next |
| Body | single line spacing, 0 after, Thai distributed (thaiDistribute) alignment, first line indented by one tab |
| Bullet | tab + "•  " typed (not Word list numbering); sub-items "- "; ordered items "1) 2)" |
| Status line | bold "สถานะ: " + normal value, never italic, 1pt / 3pt |
| Figure | inline image 16 cm wide (height capped 12 cm), centred in a one-cell frame with 1pt grey 808080 border; caption in a separate centred paragraph below, the WHOLE line bold: "รูปภาพที่ N <description>" |
| Figure numbers | one continuous sequence 1..N across the whole report (reviewer rule); cite ranges as "ตามรูปภาพที่ 1 - 2" |
| Data table | 16 cm, centred, 0.5pt BFBFBF borders; header row fill E7E6E6, bold, centred and repeated on every page; body cells left aligned; all cells 1.5 line spacing, 0.18 cm padding, vertically centred; rows do not split; widths sum to 9071 |
| Ending | 3. บทสรุปและแนวทางแก้ไข (prose + bullets), bold "หมายเหตุ:" line + indented note, blank line, "ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ" + date (พ.ศ.) |

Header (from template, kept as-is): "ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ" 12pt left, TLP:AMBER traffic light
right, rule below. Footer: "N | Page" left, TLP:AMBER badge centred.

## Wording rules
- **Mandatory companion skill (apply 100% verbatim without reduction):** Always read and enforce `thai-clear-technical-writing/SKILL.md` in full (all 7 Core Decision Principles, Verification Checklist, and Gotchas — terminology decision matrix, formal register with zero colloquial shorthand, unambiguous clause structure with explicit connectors, mechanism-first phrasing, explicit actor/agency, format-aware adaptation, and layout-aware tightening with <= 0.3 pt condense ceiling and stray soft line-break removal).
- Complete official Thai SOC / NCSA analyst sentences, not note fragments. Introduce lists with a lead
  sentence such as "... มีดังนี้".
- **Purpose-driven, zero-ambiguity prose (Action -> Operational Goal):** Avoid vague phrases that hide
  why an action was taken (e.g., "เพื่อพิสูจน์ทราบความเป็นเจ้าของ", "เพื่อตรวจสอบเบื้องต้น"). Always state
  clearly *what* was checked and *what operational question/decision* it answers (e.g., "เพื่อพิสูจน์ทราบว่า
  หมายเลขไอพีดังกล่าวเป็นโครงสร้างพื้นฐานภายนอกของผู้โจมตี หรือเป็นเครื่องขององค์กรที่ถูกยึดไปใช้เป็น C2")
  so readers immediately understand what each step aims to achieve.
- Use natural Thai-English cybersecurity practitioner phrasing directly inline instead of stiff literal
  Thai transliterations or repetitive `(English)` parentheticals: write `Script` (not `สคริปต์`),
  `Lateral Movement`, `Cloud`, `Security Headers`, `Port`, `Host`, `thread`, `log`, `Passive Reconnaissance`,
  `OSINT`, `Command-and-Control หรือ C2`, `Static Analysis`. Avoid machine-translation artifacts
  ("ยอดขอ / ยอดตอบ / หัวข้อตอบ / นิ้วมือบริการ").
- Always preserve exact case-sensitive code, URL, API path, and identifier tokens verbatim inside code
  blocks, IoC tables, and path citations (e.g., `/scriptText`, `script =`, `/api/_wisp/*`) — never let
  prose terminology normalization alter case-sensitive code identifiers.
- Keep narrative paragraphs crisp (3–5 sentences / ~4–6 lines max) to avoid awkward `thaiDistribute` word
  stretching before long English paths/URLs. For dense network/host enumerations in Section 1, use a parent
  `bullet` lead-in (`... ได้แก่`) followed by indented `dash` (`- `) sub-items, and always write explicit
  full subnet ranges (`10.251.128 - 10.251.130.0/24`, never `10.251.128 - 130.0/24`).
- Never speculate or invent attack dates from workspace folder suffixes (e.g., `aeon_dig_1112`) or zip
  `mtime`; state strictly what the evidence proves and name the internal logs needed to confirm timestamps.
- Do NOT append repetitive standalone `สถานะ: Tested (...)` lines under narrative subsections; keep
  `สถานะ` (`Tested` / `Not Tested` / `Inconclusive`) strictly inside structured Port/Service or Stage tables.
- Cite every figure in the text before it: "ตามรูปภาพที่ N", or a range "ตามรูปภาพที่ 1 - 2" for consecutive figures; N must match the continuous caption number.
- Dates in พ.ศ. with spaces: "17 ตุลาคม พ.ศ. 2569".
- Never mention internal automation platform names, job IDs, or tool artifacts anywhere in the report
  (e.g., `ARTEX`, `Task #N`, `Finding ID: N`, `Control Plane`, `TestOnly`, `Project-Malaria`, `Report Studio`,
  `HexStrike`, `Dossier`). Ground Section 1 (`1. ขอบเขตและลักษณะการตรวจสอบ`) directly in the real incident
  notification, referral email, or evidence package received by `ฝ่ายปฏิบัติการทางไซเบอร์` (what was received,
  when/context, assessment method such as passive reconnaissance or static analysis without running scripts,
  credential redaction confirmation, followed by a lead sentence `... มีดังนี้` and concise bulleted list of
  the concrete target systems/IPs/artifacts in scope).
- No em dash (—) anywhere, including captions and code annotations; use words, brackets or "-". No stray
  CJK characters from machine translation (transliterate foreign UI titles into Latin/Thai in body text so
  TH SarabunPSK renders cleanly without blank gaps).
- Keep recommendations concise, concrete, and free of filler buzzwords (e.g., `เพื่อให้ระบบแจ้งเตือนได้`
  rather than `เพื่อแจ้งเตือนแบบเรียลไทม์`).
- When a reviewer comment is ambiguous, explain both readings to the user before changing numbering.

## Layout don'ts
- Do not push content to the next page with runs of empty paragraphs; use `page_break()` or
  `new_page=True`.
- Do not split one sentence into several paragraphs to force line breaks.
- Do not split a caption into two paragraphs; let it wrap.
- Do not use 14pt captions, centred titles, the Sarabun face as the body font (use TH SarabunPSK),
  justified-both body (use Thai distributed), more than three top-level sections, or per-section
  "รูปภาพที่ 1.2" numbers (older styles, superseded by this edition).

## Evidence and scope
- Defensive document: findings and remediation only, no exploit steps, bypass methods or working
  access paths. Reduce any proof-of-concept to finding + impact + remediation; hand raw exploit detail
  to the system owner through a controlled channel.
- Redact in screenshots and text according to the report's `redact_mode`: default `partial` (e.g., `Ae****23`
  so system owners can verify which credential leaked without exposing the full plaintext), `full` (`********`
  for broader sharing), or `none` (internal ops TLP:AMBER working copy only). Always ensure the disclosure
  statement in Section 1 and `หมายเหตุ:` matches the active redaction mode. Also redact phone numbers, reporter
  emails, and direct access paths of unfixed systems.
- Referring police letters: cite the letter number and date; keep victim and mule-account personal
  data out of the technical report.
- Evidence sources: prefer authoritative ones (registrar RDAP, CT logs via crt.sh/Cert Spotter, RIR
  WHOIS) and corroborate with a second source; record access time (UTC) and SHA-256 of saved raw
  responses. No links to third-party AI workspaces or personal clouds.
- Verify externally-sourced claims (CVE IDs, CVSS, CISA KEV, vendor advisories) against primary sources
  before release; label CVSS by version (v3.1 vs v4.0) rather than mixing scores.
- Keep PASS/FAIL/NOT_DETERMINED honest: timeouts are NOT_DETERMINED, never PASS. Keep unique IPs vs
  IP:Port targets vs cameras distinct.

## Report structures (all use the 3-section standard above)
- OSINT / phishing: 2.1 domain/owner + DNS/Cloudflare + SSL timeline overview · 2.2 structure/behaviour +
  endpoint table · 2.3 findings (C2/external links, misconfig) + status · 2.4 screenshots/HTTP evidence.
- VA / web-API: 2.1 WSTG/OWASP checklist table · 2.2 per-test results · 2.3 per-finding risk tables
  (WSTG-ID, severity, OWASP Risk Rating, evidence, remediation) · 2.4 HTTP Response / screenshot evidence.
- Reverse engineering: 2.1 flow/sequence overview · 2.2 analysis steps (ดำเนินการ/จุดประสงค์/ผลที่พบ +
  figures) · 2.3 findings + IoC + MITRE ATT&CK · 2.4 evidence.

## build_report.py
```python
# -*- coding: utf-8 -*-
"""build_report.py: NCSA TLP:AMBER report builder (house style of the approved edition (TH SarabunPSK, Thai-distributed body, whole-bold captions, continuous figure numbers)).

Keeps everything from TEMPLATE (headers, footers, TLP badges, embedded Sarabun font, styles)
and replaces only the body. TEMPLATE = the latest approved report .docx (preferred) or template.docx.

    from build_report import Report
    r = Report("approved.docx")
    r.title("[TLP:AMBER] รายงานผลการตรวจสอบ...")      # bold, LEFT aligned
    r.title("ชื่อระบบ (domain)")
    r.date("วันที่จัดทำรายงาน 7 ตุลาคม พ.ศ. 2569")
    r.heading("1. ขอบเขตและลักษณะการตรวจสอบ")
    r.plain("ย่อหน้า ...")                             # leading tab + justified (both)
    r.bullet("รายการ")                                 # tab + "•  "
    r.lead("ข้อจำกัดของขอบเขต:", "ข้อความ")             # bold label + normal text
    r.sub("2.1 หัวข้อย่อย")                             # sub-heading (does not reset the continuous figure counter)
    r.figure("shot.png", "คำบรรยาย")                   # 16 cm framed image + caption "รูปภาพที่ N" below
    r.placeholder("คำบรรยาย")                          # empty frame waiting for a screenshot
    r.table([["หัว","หัว"],["a","b"]], [3200, 5871])   # widths in twips, sum 9071
    r.status("Tested (...)")
    r.page_break()                                     # never pad with empty paragraphs
    r.note("รายงานฉบับนี้ ...")                         # bold "หมายเหตุ:" line + indented text
    r.signature("7 ตุลาคม พ.ศ. 2569")
    r.save("/mnt/user-data/outputs/report.docx")
"""
import os, re, shutil, zipfile

CONTENT_W = 9071            # twips: A4 21.0 cm minus left 3.00 cm and right 2.00 cm = 16.0 cm
IMG_W = 5760000             # EMU: 16.0 cm (full content width)
IMG_MAX_H = 4320000         # EMU: 12.0 cm, keeps two framed figures per page
PGMAR = ('<w:pgMar w:top="1123" w:right="1134" w:bottom="648" w:left="1701" '
         'w:header="680" w:footer="680" w:gutter="0"/>')
RF = ('<w:rFonts w:ascii="TH SarabunPSK" w:eastAsia="Sarabun" '
      'w:hAnsi="TH SarabunPSK" w:cs="TH SarabunPSK"/>')
MONO = ('<w:rFonts w:ascii="Courier New" w:eastAsia="Courier New" '
        'w:hAnsi="Courier New" w:cs="TH SarabunPSK"/>')
IMG_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"


def _esc(t):
    return str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _run(text="", b=False, sz=32, color="000000", tab=False, font=RF):
    bb = "<w:b/><w:bCs/>" if b else ""
    t = f'<w:t xml:space="preserve">{_esc(text)}</w:t>' if text != "" else ""
    return (f'<w:r><w:rPr>{font}{bb}<w:color w:val="{color}"/><w:sz w:val="{sz}"/>'
            f'<w:szCs w:val="{sz}"/></w:rPr>{"<w:tab/>" if tab else ""}{t}</w:r>')


def _p(runs, jc="thaiDistribute", before=0, after=0, ind="", keep=False, pbb=False, sz=32, font=RF, line=240):
    j = f'<w:jc w:val="{jc}"/>' if jc else ""
    k = "<w:keepNext/>" if keep else ""
    pb = "<w:pageBreakBefore/>" if pbb else ""
    return (f'<w:p><w:pPr>{k}{pb}<w:spacing w:before="{before}" w:after="{after}" '
            f'w:line="{line}" w:lineRule="auto"/>{ind}{j}<w:rPr>{font}<w:sz w:val="{sz}"/>'
            f'<w:szCs w:val="{sz}"/></w:rPr></w:pPr>{runs}</w:p>')


class Report:
    def __init__(self, template, fig_numbering="continuous"):
        """fig_numbering: 'continuous' (approved: 1..N across the whole report) or 'per_section'."""
        self.template = os.path.abspath(template)
        with zipfile.ZipFile(self.template) as z:
            self._names = z.namelist()
            doc = z.read("word/document.xml").decode("utf-8")
            self._rels = z.read("word/_rels/document.xml.rels").decode("utf-8")
            keep = set()
            for n in self._names:  # media still used by headers/footers
                if re.match(r"word/_rels/(header|footer)\d*\.xml\.rels$", n):
                    keep |= {"word/" + m for m in re.findall(r'Target="(media/[^"]+)"', z.read(n).decode())}
        self._head = doc[:doc.index("<w:body>") + len("<w:body>")]
        sect = re.findall(r"<w:sectPr[ >].*?</w:sectPr>", doc, re.S)[-1]
        self._sectpr = re.sub(r"<w:pgMar [^>]*/>", PGMAR, sect)
        # drop the template's body images (relationships + media) so they do not bloat the output
        self._drop = set()
        for m in re.finditer(r'<Relationship [^>]*Type="' + re.escape(IMG_REL) + r'"[^>]*/>', self._rels):
            tgt = re.search(r'Target="([^"]+)"', m.group(0)).group(1)
            if "word/" + tgt not in keep:
                self._drop.add("word/" + tgt)
        self._rels = re.sub(r'<Relationship [^>]*Type="' + re.escape(IMG_REL) + r'"[^>]*/>', "", self._rels)
        self.blocks, self._images = [], []
        self._rid, self._did = 900, 900
        self.fig_numbering, self._fig = fig_numbering, 0

    # ---------------- text ----------------
    def title(self, text):
        self.blocks.append(_p(_run(text, b=True), jc=""))

    def date(self, text):
        self.blocks.append(_p(_run(text), jc="", after=220))

    def heading(self, text, new_page=False):
        if self.fig_numbering == "per_section":
            self._fig = 0
        self.blocks.append(_p(_run(text, b=True), jc="both", before=180, after=60, keep=True, pbb=new_page))

    def sub(self, text, new_page=False):
        if self.fig_numbering == "per_section":
            self._fig = 0
        self.blocks.append(_p(_run(text, b=True), jc="both", before=100, after=40, keep=True, pbb=new_page))

    def plain(self, text, tab=True):
        self.blocks.append(_p(_run(text, tab=tab)))

    def lead(self, label, text):
        self.blocks.append(_p(_run(label.rstrip() + " ", b=True, tab=True) + _run(text)))

    def bullet(self, text):
        self.blocks.append(_p(_run("•  " + text, tab=True)))

    def dash(self, text):
        self.blocks.append(_p(_run("- " + text, tab=True)))

    def numbered(self, n, text):
        self.blocks.append(_p(_run(f"{n}) {text}", tab=True)))

    def status(self, value):
        self.blocks.append(_p(_run("สถานะ: ", b=True) + _run(value), jc="both", before=20, after=60))

    def note(self, text):
        self.blocks.append(_p(_run("หมายเหตุ: ", b=True), jc="", before=120, keep=True))
        self.blocks.append(_p(_run(text), ind='<w:ind w:firstLine="720"/>'))

    def signature(self, date_text, unit="ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ"):
        self.blocks.append(_p("", jc=""))
        self.blocks.append(_p(_run(unit), jc="both"))
        self.blocks.append(_p(_run(date_text), jc="both"))

    def spacer(self):
        self.blocks.append(_p("", jc=""))

    def page_break(self):
        self.blocks.append('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')

    def code_block(self, lines, sz=18):
        """monospace box (e.g. source tree); Thai falls back to Sarabun."""
        paras = "".join(_p(_run(ln if ln.strip() else " ", sz=sz, color="333333", font=MONO),
                           jc="left", ind='<w:ind w:left="120"/>', sz=sz, font=MONO) for ln in lines)
        self.blocks.append(self._frame(paras, border="BFBFBF", bsz=4, fill="F7F7F7", height=None) + _p("", jc=""))

    # ---------------- figures ----------------
    def _frame(self, inner, border="808080", bsz=8, fill=None, height=3000):
        bd = "".join((f'<w:{s} w:val="single" w:sz="{bsz}" w:space="0" w:color="{border}"/>' if border
                      else f'<w:{s} w:val="nil"/>') for s in ("top", "left", "bottom", "right"))
        shd = f'<w:shd w:val="clear" w:color="auto" w:fill="{fill}"/>' if fill else ""
        h = f'<w:trHeight w:val="{height}" w:hRule="atLeast"/>' if height else ""
        return (f'<w:tbl><w:tblPr><w:tblW w:w="{CONTENT_W}" w:type="dxa"/><w:jc w:val="center"/>'
                f'<w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="60" w:type="dxa"/>'
                f'<w:left w:w="60" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:right w:w="60" w:type="dxa"/>'
                f'</w:tblCellMar><w:tblLook w:val="04A0"/></w:tblPr><w:tblGrid><w:gridCol w:w="{CONTENT_W}"/>'
                f'</w:tblGrid><w:tr><w:trPr><w:cantSplit/>{h}<w:jc w:val="center"/></w:trPr><w:tc><w:tcPr>'
                f'<w:tcW w:w="{CONTENT_W}" w:type="dxa"/><w:tcBorders>{bd}</w:tcBorders>{shd}'
                f'<w:vAlign w:val="center"/></w:tcPr>{inner}</w:tc></w:tr></w:tbl>')

    def _caption(self, text):
        self._fig += 1
        self.blocks.append(_p(_run(f"รูปภาพที่ {self._fig} " + text, b=True),
                              jc="center", before=40, after=120))
        return self._fig

    def figure(self, image_path, caption, width_cm=None, border=True):
        """inline image 16 cm wide (or width_cm) in a framed cell, caption below. Returns figure number."""
        from PIL import Image
        n = len(self._images) + 1
        rid, did = f"rId{self._rid}", self._did
        self._rid += 1; self._did += 1
        ext = os.path.splitext(image_path)[1].lower() or ".png"
        arc = f"rpt_fig{n}{ext}"
        self._images.append((arc, os.path.abspath(image_path), rid))
        w, h = Image.open(image_path).size
        cx = int(width_cm * 360000) if width_cm else IMG_W
        cy = int(cx * h / w)
        if cy > IMG_MAX_H:
            cx, cy = int(cx * IMG_MAX_H / cy), IMG_MAX_H
        A = "http://schemas.openxmlformats.org/drawingml/2006/main"
        drawing = (f'<w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{cx}" cy="{cy}"/>'
                   f'<wp:effectExtent l="0" t="0" r="0" b="0"/><wp:docPr id="{did}" name="figure{n}"/>'
                   f'<wp:cNvGraphicFramePr><a:graphicFrameLocks xmlns:a="{A}" noChangeAspect="1"/></wp:cNvGraphicFramePr>'
                   f'<a:graphic xmlns:a="{A}"><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
                   f'<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:nvPicPr>'
                   f'<pic:cNvPr id="{did}" name="figure{n}"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill>'
                   f'<a:blip r:embed="{rid}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr>'
                   f'<a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm><a:prstGeom prst="rect">'
                   f'<a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing>')
        cell = _p(f'<w:r><w:rPr><w:noProof/></w:rPr>{drawing}</w:r>', jc="center", keep=True)
        self.blocks.append(self._frame(cell, border="808080" if border else None, height=None))
        return self._caption(caption)

    def placeholder(self, caption, note="[ พื้นที่สำหรับแนบภาพหน้าจอ ]", height=3000):
        cell = _p(_run(note, color="808080"), jc="center", keep=True)
        self.blocks.append(self._frame(cell, height=height))
        return self._caption(caption)

    # ---------------- tables ----------------
    def table(self, rows, widths, header=True):
        """data table: 16 cm, BFBFBF 0.5 pt borders, grey bold header row repeated on each page."""
        assert abs(sum(widths) - CONTENT_W) <= 5, f"widths must sum to {CONTENT_W}, got {sum(widths)}"
        bd = "".join(f'<w:{s} w:val="single" w:sz="4" w:space="0" w:color="BFBFBF"/>'
                     for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
        out = [f'<w:tbl><w:tblPr><w:tblW w:w="{CONTENT_W}" w:type="dxa"/><w:jc w:val="center"/>'
               f'<w:tblBorders>{bd}</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar>'
               f'<w:top w:w="100" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:bottom w:w="100" w:type="dxa"/>'
               f'<w:right w:w="100" w:type="dxa"/></w:tblCellMar><w:tblLook w:val="04A0"/></w:tblPr><w:tblGrid>'
               + "".join(f'<w:gridCol w:w="{w}"/>' for w in widths) + "</w:tblGrid>"]
        for i, row in enumerate(rows):
            hd = header and i == 0
            trpr = "<w:cantSplit/>" + ("<w:tblHeader/>" if hd else "")
            cells = ""
            for j, c in enumerate(row):
                shd = '<w:shd w:val="clear" w:color="auto" w:fill="E7E6E6"/>' if hd else ""
                cells += (f'<w:tc><w:tcPr><w:tcW w:w="{widths[j]}" w:type="dxa"/>{shd}<w:vAlign w:val="center"/>'
                          f'</w:tcPr>{_p(_run(c, b=hd), jc="center" if hd else "left", line=360)}</w:tc>')
            out.append(f'<w:tr><w:trPr>{trpr}<w:jc w:val="center"/></w:trPr>{cells}</w:tr>')
        out.append("</w:tbl>")
        self.blocks.append("".join(out) + _p("", jc=""))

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
        open(os.path.join(tmp, "word/document.xml"), "w", encoding="utf-8").write(doc)
        open(os.path.join(tmp, "word/_rels/document.xml.rels"), "w", encoding="utf-8").write(rels)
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
                    fp = os.path.join(root, fn)
                    z.write(fp, os.path.relpath(fp, tmp))
        shutil.rmtree(tmp)
        return out_path
```