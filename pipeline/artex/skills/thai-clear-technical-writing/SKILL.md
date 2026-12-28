---
name: thai-clear-technical-writing
description: Write, edit, and humanize formal, professional, and technical Thai prose across any domain including government and agency reports, executive memos, policy briefs, business proposals, official correspondence, technical and cybersecurity advisories, presentation slides, diagrams, and explanatory answers. Use whenever drafting, reviewing, polishing, or translating Thai content where unambiguous phrasing, formal Thai register, explicit cause-and-effect connectors, and disciplined Thai-vs-English terminology decisions matter.
---
# Thai Clear Technical Writing

Produce natural, unambiguous, publication-ready Thai prose across formal, executive, policy, business, and technical domains. Apply explicit decision rules for terminology, register, clause structure, precision, and layout-aware tightening so every sentence reads like an experienced Thai specialist or executive communicator rather than a machine translation.

## When to Use

- Drafting or revising formal Thai documents: reports, policy briefs, proposals, executive memos, official letters, meeting summaries, or advisories
- Polishing Thai wording on presentation slides, tables, infographics, and architecture or process diagrams where space is tight
- Auditing Thai drafts for ambiguity, colliding clauses, colloquial shorthand, redundancy, or awkward literal translations ("translationese")
- Explaining complex technical, regulatory, operational, or strategic concepts (in IT, cybersecurity, management, policy, finance, or general domains) in clear, natural Thai

## Core Decision Principles

### 1. Terminology Decision Matrix (English Direct vs. Formal Thai)

Choose the form that gives the highest clarity and authority for the target audience. Avoid awkward Thai calques that sound artificial or obscure widely accepted professional terms.

- **Use standard English terms directly (without awkward Thai calques)** when the English term is standard in Thai professional or technical usage, or when the Thai translation feels clumsy or ambiguous.
  - General and business: prefer `Best Practice`, `Stakeholder`, `KPI`, `Roadmap`, `Governance`, `Compliance`, `Workflow`, `Pain Point`, `Benchmark`, `Feedback`, `Risk Assessment` over stiff literal translations when writing for modern professional audiences.
  - Technical and cybersecurity: prefer `Local Network`, `Local Disk`, `Lateral Movement`, `Natural Language`, `Agent Enrollment`, `Quarantine`, `Traffic`, `Noise`, `Correlation`, `Schema Validation`, `SOC Analyst`, `Air-Gapped`, `Offline`, `Passive` over calques (`เน็ตเวิร์กท้องถิ่น`, `การเคลื่อนที่ด้านข้าง`, `ภาษาธรรมชาติ`, `ข้อมูลขยะ`).
- **Use formal Thai** for verbs, actions, governance, impacts, and relationships where Thai is natural and authoritative (`ป้องกัน`, `ตรวจจับ`, `ดำเนินการ`, `ประเมินความเสี่ยง`, `ยกระดับ`, `บูรณาการ`, `กำหนดมาตรการ`, `ควบคุมสิทธิ์การเข้าถึง`).
- **Use Thai + English in parentheses once** only on first mention when introducing a specialized concept to a mixed or non-specialist executive audience (`เครื่องล่อ (Decoy)`, `การประเมินผลกระทบด้านข้อมูลส่วนบุคคล (DPIA)`). Do not repeat the parenthetical gloss on every slide or bullet.

### 2. Formal Register and Zero Colloquial Shorthand

Never clip formal Thai verbs or nouns into spoken shorthand in written reports, memos, slides, or diagrams, even when space is tight. Clipped phrasing lowers institutional authority.

- Avoid `กัน...` (such as `กันการ Pivot`, `กันความเสี่ยง`, `กัน Storm`) -> Prefer `ป้องกัน...` (`ป้องกันการ Pivot`, `ป้องกันความเสี่ยง`, `ป้องกัน Alert Storm`)
- Avoid `จับ...` (such as `จับความผิดปกติ`, `จับ Lateral Movement`) -> Prefer `ตรวจจับ...` (`ตรวจจับความผิดปกติ`, `ตรวจจับ Lateral Movement`)
- Avoid `เช็ก...` / `ดู...` -> Prefer `ตรวจสอบ...` / `ติดตาม...`
- Avoid `ตั้งค่า` / `ตั้งเงื่อนไข` in formal policy or spec text -> Prefer `กำหนดค่า` / `กำหนดเงื่อนไข` / `กำหนดมาตรการ`
- Avoid `ถามด้วยภาษาคน` / `ข้อมูลขยะ` -> Prefer `สืบค้นด้วย Natural Language` / `ลด Noise` or `คัดกรองข้อมูลที่ไม่เกี่ยวข้อง`

### 3. Unambiguous Clause Structure and Explicit Connectors

Thai prose does not use commas to separate dependent clauses, so placing two clauses side by side with only a space creates ambiguity about which phrase modifies which.

- **Lead with the condition, then bridge cleanly to the conclusion.** Put the condition first (`หาก...` / `กรณีที่...`), connect with an explicit causal linker (`ดังนั้น`), and state the action or recommendation clearly (`แนวทาง Best Practice คือ...` / `จึงควรดำเนินการ...`).
  - Avoid: `เพราะระบบมีข้อจำกัดด้านงบประมาณ แนวทางที่เหมาะสมหากต้องใช้งานร่วมกันคือแยกสิทธิ์การเข้าถึง`
  - Prefer: `หากต้องใช้งานระบบร่วมกันภายใต้ข้อจำกัดด้านงบประมาณ ดังนั้นแนวทางที่เหมาะสมคือการแยกสิทธิ์การเข้าถึงอย่างชัดเจน`
- **Bridge every cause, purpose, and contrast explicitly.** Use `เพื่อ`, `เนื่องจาก... จึง...`, `ดังนั้น`, `โดย`, `พร้อม`, `ส่งผลให้`, `อย่างไรก็ตาม`, or `ทั้งนี้`, or split into two clean sentences.
- **Cap each sentence at two logical clauses.** When a sentence stacks condition + background + exception + action, split it into two sentences so the reader never loses track of the main point.

### 4. Mechanism-First and Meaning-First Phrasing

Literal word-for-word translations from English often sound paradoxical or distort what actually happens. Express the real mechanism, intent, or practical effect in clear Thai.

- Avoid: `Honeypot ถูกออกแบบมาให้ถูกโจมตี` (sounds like intentionally building a broken system)
- Prefer: `Honeypot ทำหน้าที่เป็นเครื่องล่อ (Decoy) เพื่อดักจับพฤติกรรมผู้บุกรุก จึงมีความเสี่ยงถูกเข้าถึงสูงกว่าเครื่องปกติ`
- Avoid: `นำเนื้อหาอีเมลไปสร้างและแสดงผลเป็นหน้าเว็บ` (implies an email builds a standalone website)
- Prefer: `นำโค้ด HTML ในอีเมลไปประมวลผลและแสดงผลบนหน้าเว็บเมล`
- Avoid: `นโยบายนี้ขับเคลื่อนความร่วมมือแบบองค์รวมอย่างมีประสิทธิภาพ` (vague buzzwords)
- Prefer: `นโยบายนี้กำหนดขั้นตอนการประสานงานร่วมกันระหว่างหน่วยงาน เพื่อให้การส่งต่อข้อมูลและการตัดสินใจรวดเร็วขึ้น`

### 5. Explicit Actor and Agency

Never attribute human intent, decisions, or control to an abstract rule, document, bug, or system component. Name the exact actor (`หน่วยงาน`, `ผู้บริหาร`, `คณะทำงาน`, `ผู้ใช้งาน`, `ผู้ดูแลระบบ`, `ระบบ`, `ผู้ไม่หวังดี`).

- Avoid: `ตามเงื่อนไขที่ช่องโหว่กำหนด` -> Prefer `ตามเงื่อนไขที่ทำให้ช่องโหว่ทำงาน`
- Avoid: `เอกสารฉบับนี้ตัดสินใจปรับแผน` -> Prefer `คณะทำงานเห็นชอบให้ปรับแผนตามรายละเอียดในเอกสารฉบับนี้`

### 6. Format-Aware Adaptation

Keep terminology and formal register consistent while adapting sentence rhythm and density to the medium:

- **Formal Reports, Memos, and Policy Briefs**: Complete, well-connected sentences (`เนื่องจาก... จึง...`, `ทั้งนี้`, `ส่งผลให้`), clear logical progression from context to decision or recommendation, and consistent terminology throughout.
- **Executive Slides, Tables, and Diagrams**: Scannable, verb-led phrases (`แยก VLAN ออกจาก Production LAN โดยสมบูรณ์ พร้อมกำหนด DENY ALL ขาออกทั้งหมด`). Keep full formal verbs (`ป้องกัน`, `ตรวจจับ`, `กำหนด`) instead of clipping prefixes to save two characters.
- **Emails and Stakeholder Correspondence**: Direct opening stating purpose or action needed, polite and concise Thai without stiff bureaucratic padding, and clear next steps.
- **Explanations and Q&A**: Break multi-part concepts into numbered mechanisms or principles, pair each with a concrete example, and state the practical implication clearly.

### 7. Layout-Aware Tightening (Word and PowerPoint)

- When tightening Thai copy to fix awkward line breaks or prevent single-word trailing orphans, rephrase concisely rather than compressing character spacing.
- Never condense character spacing tighter than 0.3 pt in Word documents. If 0.3 pt still leaves an awkward wrap or split phrase, reword the sentence instead.
- Remove stray manual soft line breaks when editing documents or slides so text flows naturally within its frame.

## Verification Checklist

Before finalizing any Thai document, slide deck, email, or diagram:

- Every conditional, causal, or purpose clause uses an explicit Thai connector (`หาก... ดังนั้น...`, `เนื่องจาก... จึง...`, `เพื่อ`, `ส่งผลให้`) with zero colliding clauses.
- Technical, business, and policy terms follow a consistent Thai-vs-English decision rule with no awkward literal calques.
- Zero colloquial shorthand (`กัน...`, `จับ...`, `เช็ก...`, `ภาษาคน`, `ข้อมูลขยะ`) remains in headings, body copy, tables, or diagrams.
- Every statement reflects the real mechanism or concrete action with an explicit actor, avoiding empty buzzwords.
- Reading the text aloud sounds like an articulate Thai professional briefing a peer or executive.

## Gotchas

- **Over-editing fixed identifiers**: Keep official organization names, legal/policy titles, product names, protocols, IDs, dates, and quoted references intact while polishing surrounding Thai prose.
- **Cross-asset inconsistency**: When a deck includes embedded diagrams, tables, or companion reports, verify that the same concept uses identical formal phrasing across every asset (for example, `ป้องกันการ Pivot` consistently in both diagram labels and slide bullets).
- **Over-formalizing into stiff bureaucratese**: Formal Thai should be crisp, clear, and readable; avoid stacking redundant filler words (`ในส่วนของ`, `ทั้งนี้ทั้งนั้นในเรื่องของ`, `เพื่อเป็นการดำเนินการในการ`) that add length without meaning.
