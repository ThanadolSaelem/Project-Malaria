# llama.cpp กับ Colibri สำหรับ Project-Malaria

**ข้อแนะนำ:** คง `llama.cpp` เป็นระบบหลัก และพิจารณา Colibri เป็น backend ทดลองแยกเมื่อมีเหตุจำเป็นต้องรันโมเดล MoE ขนาดใหญ่ที่ weights ไม่พอดีกับ RAM/GPU ที่มีอยู่ llama.cpp เป็น inference engine ทั่วไป ส่วน Colibri เน้นการจัดวางและสตรีม weights ขนาดใหญ่ระหว่าง GPU, RAM และ disk [1] [2]

## เทียบตามการใช้งาน

| ประเด็น | llama.cpp | Colibri |
|---|---|---|
| จุดมุ่งหมาย | รัน LLM และ multimodal models บนฮาร์ดแวร์หลายชนิด พร้อม OpenAI-compatible server [1] | รันโมเดลใน catalog ที่รองรับ โดยเน้น MoE ขนาดใหญ่และการจัดวาง weights ระหว่าง RAM, GPU และ disk [2] |
| ความเข้ากับ Project-Malaria | ตรงกับระบบปัจจุบัน: Model Studio ใช้ local GGUF, startup scripts เรียก `llama-server` และ portable migration ตรวจหา `llama-server` [Project README](README.md) · [Mac config](pipeline/mac/llama.env.example) · [migration script](pipeline/portable_migrate.py) | ต่อเป็น backend เพิ่มผ่าน LiteLLM ได้เพราะมี chat/completions API แบบ OpenAI-compatible แต่ Model Studio และ workflow ย้ายเครื่องที่ตรวจยังผูกกับ `llama-server`/GGUF จึงไม่ใช่การสลับแทนโดยไม่ปรับ integration [Project README](README.md) [6] |
| Mac / Apple Silicon | Metal เปิดเป็นค่าเริ่มต้นใน build บน macOS [3] | มี Metal backend สำหรับ Apple Silicon แต่เอกสารระบุว่าเป็น **experimental** และรายละเอียดการรองรับต่างกันตาม engine/model [4] |
| โมเดลและงานที่เหมาะ | เหมาะกับโมเดล GGUF และ role ที่โปรเจกต์ใช้อยู่ รวมถึง Qwen3-Embedding ที่ ARTEX เรียกผ่านพอร์ต 8095 [Mac config](pipeline/mac/llama.env.example) · [node config](pipeline/node-config.json) · [LiteLLM config](pipeline/litellm-config.yaml) | เหมาะกับโมเดลใน catalog ของ Colibri โดยเฉพาะกรณีที่ต้องสตรีม experts จาก disk; ความเร็วขึ้นกับเครื่องและ storage [2] |
| API และความสามารถ | `llama-server` มี chat, embeddings และ reranking APIs รวมถึง continuous batching, parallel slots และ multimodal support [5] ความสามารถของ server ไม่ได้หมายความว่า ARTEX เปิด reranking แล้ว; retrieval ใน [playbook source](pipeline/artex/db/playbook_memory.go) ยังใช้ hybrid SQL scoring | `coli serve` มี chat/completions และ System One APIs; tool calling ขึ้นกับ engine/model และเอกสาร API ไม่ได้ระบุ embeddings หรือ reranking endpoint [6] |
| Slots และ roles | โปรเจกต์เปิด `llama-server` แยกตาม role; ตัวอย่าง Mac ตั้ง `-np 1` ต่อ process [Mac config](pipeline/mac/llama.env.example) Slots ใช้กับคำขอ/บทสนทนาบนโมเดลที่โหลดอยู่ ไม่ใช่เลือกโมเดลคนละตัวต่อ slot [5] | หนึ่ง `coli serve` โหลด model process หนึ่งตัว และรองรับได้ถึง 16 KV slots สำหรับบทสนทนา [6] Slot แยก state ของบทสนทนา ไม่ได้โหลดโมเดลต่างกันตาม role; ถ้าแยกโมเดลตาม role ต้อง route ไปยัง instance/model ที่เหมาะสม |
| Latency และทรัพยากร | เป็น baseline ที่โปรเจกต์ใช้แล้วและมี Metal/GPU offload; ความเร็วจริงขึ้นกับโมเดล, quantization, context และ concurrency [3] | จุดเด่นคือการ fit โมเดลขนาดใหญ่ด้วยการใช้ disk ช่วย แต่การอ่าน experts จาก disk อาจทำให้ throughput ขึ้นกับ bandwidth ของ storage; ไม่มีเหตุให้คาดว่าจะเร็วกว่า llama.cpp โดยทั่วไป [2] [4] |

## ผลต่อระบบปัจจุบัน

Project-Malaria ตั้ง local roles ผ่าน `llama-server` บนพอร์ต 8090–8093 และตั้ง Qwen3-Embedding ที่พอร์ต 8095 ตามไฟล์ [Mac config](pipeline/mac/llama.env.example) และ [node config](pipeline/node-config.json) การตั้งค่า embedding ของ ARTEX อยู่ใน [LiteLLM config](pipeline/litellm-config.yaml) ด้วย ส่วนการย้ายเครื่อง rediscover `llama-server` ตาม [portable migration script](pipeline/portable_migrate.py) จึงเหมาะที่จะคง llama.cpp เป็นค่าเริ่มต้น

Colibri สามารถเพิ่มเป็น alias/endpoint แยกหลัง LiteLLM เพื่อทดลองโมเดลที่รองรับได้ แต่การให้ Model Studio ตรวจจับ `coli serve`, ผูก role/slot และย้ายการตั้งค่า Colibri ระหว่าง Mac กับ Windows ต้องเพิ่ม integration แยก Colibri เอง เอกสาร API ของ Colibri ระบุ chat/completions และ System One ไม่ใช่ embeddings จึงไม่ควรเอามาแทน Qwen3-Embedding ใน ARTEX [6]

ทั้งสองระบบมี slots สำหรับบทสนทนาหลายชุด แต่ไม่ใช่กลไกเลือกโมเดลคนละตัวให้แต่ละ role โดยอัตโนมัติ Colibri ใช้ `cache_slot` เพื่อระบุ KV context; ผู้เรียกต้องทำ mapping ระหว่าง role กับ slot เอง [6]

## คำตัดสิน

ใช้ llama.cpp ต่อเป็น default สำหรับ Model Studio, GGUF paths, role endpoints และ portable migration ส่วน Colibri เหมาะเป็น POC แยก เฉพาะเมื่อมีโมเดลใหญ่ที่ deployment ปัจจุบันรันไม่ไหวหรือไม่พอดีกับหน่วยความจำ

การเลือกจาก latency ควรใช้ workload เดียวกันบน Mac เครื่องนี้ และบันทึก time-to-first-token, tokens/second ทั้งแบบ cold และ warm, RAM/disk use, เวลารอคิวเมื่อหลาย role เรียกพร้อมกัน และความถูกต้องของ tool calls ผล benchmark ของ Colibri เป็นผลจากรุ่นเครื่อง โมเดล และการตั้งค่าเฉพาะ จึงเทียบตรงกับ Project-Malaria ไม่ได้ [2] [4]

## References

[1]: https://github.com/ggml-org/llama.cpp "llama.cpp official project"
[2]: https://github.com/JustVugg/colibri "Colibri official repository and model catalog"
[3]: https://github.com/ggml-org/llama.cpp/blob/master/docs/build.md "llama.cpp build documentation"
[4]: https://github.com/JustVugg/colibri/blob/main/docs/metal.md "Colibri Metal backend documentation"
[5]: https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md "llama.cpp server documentation"
[6]: https://github.com/JustVugg/colibri/blob/main/docs/api.md "Colibri API documentation"
