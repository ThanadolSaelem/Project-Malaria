# คู่มือเลือกโมเดลตามสเปกเครื่อง (Project-Malaria Model Guide)

คู่มือแนะนำการเลือกโมเดลและการตั้งค่า `llama-server` ให้เหมาะกับสเปกเครื่องแต่ละระดับ (ตั้งแต่เครื่อง **VRAM 4GB + RAM 16GB** ไปจนถึง **Mac Unified Memory / การ์ดจอ 24–48GB+**) รวมถึงวิธีย้ายคลัง Playbooks ระหว่างเครื่อง

---

## 1. เครื่องสเปกประหยัด: **VRAM 4GB + System RAM 16GB**

> **ข้อควรรู้เรื่องทรัพยากร:** เฉพาะ Docker Stack ของ Project-Malaria กิน System RAM ประมาณ **6–9 GB** และ VRAM 4GB ไม่สามารถโหลดโมเดลขนาด 13–40 GB อย่าง `Inkling-2-Mini-Cyber` หรือ `Cyber-Tiel-35B` ได้ แนะนำให้เลือก 1 ใน 2 สูตรด้านล่างตามความลับของงาน

### สูตรที่ 1: Hybrid (แนะนำที่สุดสำหรับงานทั่วไป — เก่งเท่าเครื่องใหญ่ ลื่น ไม่กิน RAM)
ส่งสมองหลักออก Cloud API ผ่าน LiteLLM (ตั้งคีย์ใน `pipeline/.env`) และใช้การ์ดจอ 4GB เฉพาะงาน Summarizer ในเครื่อง:
- **Planner & Worker (สมองหลัก):** ใช้ผ่าน **NVIDIA NIM / Groq / Cerebras / OpenRouter** เช่น `Qwen2.5-Coder-32B`, `DeepSeek-V3`, หรือ `Llama-3.3-70B` *(เหมาะกับแล็บหรือเป้าหมายที่ไม่ได้ติดชั้นความลับห้ามออกเน็ต)*
- **Summarizer ในเครื่อง (`:8092` บน VRAM 4GB):**
  - โมเดล: **`Qwen2.5-3B-Instruct-Q4_K_M.gguf`** (~2.0 GB)
  - คำสั่ง `llama-server`:
    ```bash
    llama-server -m Qwen2.5-3B-Instruct-Q4_K_M.gguf \
      --host 0.0.0.0 --port 8092 --alias summarizer \
      -ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 8192 --jinja
    ```

---

### สูตรที่ 2: Local 100% (กรณีงานความลับ ห้ามออกเน็ตเด็ดขาด)

> **กฎเหล็กบน RAM 16GB:** ต้องเปิด `llama-server` **แค่พอร์ตเดียว (โมเดลเดียวรับทุกหน้าที่)** ห้ามรัน 3–4 โมเดลพร้อมกันเด็ดขาด

#### ตัวเลือก A — เน้นเร็ว ลื่น อยู่ใน VRAM 4GB 100%
- **โมเดล:** `Qwen3-4B-Q4_K_M.gguf` (~2.6 GB)
- **ค่าแนะนำ:**
  ```bash
  llama-server -m Qwen3-4B-Q4_K_M.gguf \
    --host 0.0.0.0 --port 8091 --alias cyber-model \
    -ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 16384 --jinja
  ```
- **จุดเด่น:** ลงการ์ดจอ 4GB ได้มิดพร้อม KV Cache `q8_0` วิ่งเร็วมาก และตัว PentAGI Runtime (Lean Tools + JSON Auto-Fixer) ที่ติดตั้งไว้ใน ARTEX จะช่วยประคองให้โมเดล 4B เรียก Tool ได้เสถียรขึ้นมาก

#### ตัวเลือก B — เน้นฉลาดขึ้นสำหรับงานเจาะ/อ่านโค้ด (แบ่ง VRAM + System RAM)
- **โมเดล:** `Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf` หรือ `Qwen3-8B-Q4_K_M.gguf` (~4.8 GB)
- **ค่าแนะนำ:**
  ```bash
  llama-server -m Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf \
    --host 0.0.0.0 --port 8091 --alias cyber-model \
    -ngl 22 -fa on -ctk q8_0 -ctv q8_0 -c 16384 --jinja
  ```
  *(ส่งเข้า VRAM ~3.3 GB ที่เหลือ ~1.7 GB รันบน CPU/RAM — ปรับ `-ngl` ขึ้นลงได้ช่วง `18–24` ตาม VRAM ว่างจริง)*
- **จุดเด่น:** ฉลาดกว่า 4B ชัดเจนในงาน SQLi / IDOR / Code Audit โดยไม่ทำให้ RAM 16GB เต็มจนเครื่องค้าง (ความเร็วเฉลี่ยราว 8–15 tok/s)

---

## 2. เครื่องสเปกกลาง–สูง: **VRAM 16–48GB+ หรือ Mac Unified Memory 32–64GB+**

### เปรียบเทียบ `sergiogmn/Inkling-2-Mini-Cyber-GGUF` vs `Cyber-Tiel-Coder-35B-A3B`

| มิติเปรียบเทียบ | `Inkling-2-Mini-Cyber` | `Cyber-Tiel-Coder-35B-A3B` |
| :--- | :--- | :--- |
| **สถาปัตยกรรม** | `26.4B` total / **`3.4B` active** Looped MoE (+ Vision) | `35B` total / **`3.0B` active** Qwen3.5 MoE (+ Vision + MTP) |
| **ขนาดไฟล์ / RAM** | `AP-Q3_K_XL` **13.6 GB** · `IQ4_NL` **17.6 GB** · `Q6_K` **24.7 GB** | `Q4` **~22 GB** · `Q8_K_XL` **~37–40 GB** |
| **จุดเด่นหลัก** | ประหยัด RAM มาก, ปฏิเสธงานบุกต่ำ (`MITRE-120`: `100 → 1` refusal), เด่น CTI/CVE→CWE (`66%`) และ Agentic Tool (`5/5`) | เขียน Exploit/PoC และแกะ Source Code ซับซ้อนคมกว่า (`SWE-bench-Live`), ตอบไวโดยไม่ต้องเปิดคิดยาว |
| **ข้อควรระวัง** | ต้องเปิด `reasoning_effort: "medium"` และตั้ง sampling ตามสเปกผู้สร้าง | กิน RAM/VRAM มากกว่าชัดเจน |

#### คำสั่งรัน `Inkling-2-Mini-Cyber` (ตั้งค่า Sampling ตามสเปกผู้สร้าง)
```bash
llama-server \
  -m Inkling-2-Mini-Cyber-IQ4_NL.gguf \
  --mmproj mmproj-F16.gguf \
  --host 0.0.0.0 --port 8090 --alias cybermodel \
  -ngl 99 -fa on -ctk q8_0 -ctv q8_0 -c 65536 --jinja \
  --temp 1.0 --top-k 0 --top-p 1.0 --min-p 0 \
  --chat-template-kwargs '{"reasoning_effort": "medium"}'
```

---

## 3. การย้ายคลัง Playbooks ไปเครื่องใหม่

คลัง Playbooks เก็บอยู่ในฐานข้อมูล PostgreSQL (`pgvector`) จึงไม่ได้ติดไปกับ `git clone` อัตโนมัติ สามารถย้ายได้ 2 วิธี:

1. **ผ่านหน้าเว็บ (แนะนำ — 1 คลิก):**
   - เข้าเมนูซ้าย **`Agents & Tools`** → แท็บ **`Playbooks`** (`http://127.0.0.1:3000/system/playbooks`)
   - บนเครื่องเก่ากด **`Export JSON`** เพื่อดาวน์โหลดไฟล์ `malaria-playbooks-YYYY-MM-DD.json`
   - บนเครื่องใหม่กด **`Import JSON`** แล้วเลือกไฟล์เดิม (ระบบจะสร้าง `pgvector` embedding และกันซ้ำให้อัตโนมัติ)
2. **ผ่าน CLI (`pg_dump` / `psql`):**
   ```bash
   # เครื่องเก่า
   docker exec pipeline-artex-db-1 pg_dump -U artex -d artex -t semantic_playbooks --data-only --column-inserts > playbooks_backup.sql

   # เครื่องใหม่
   cat playbooks_backup.sql | docker exec -i pipeline-artex-db-1 psql -U artex -d artex
   ```
