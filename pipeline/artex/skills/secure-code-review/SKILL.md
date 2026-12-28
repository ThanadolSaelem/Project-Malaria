---
name: secure-code-review
description: ระเบียบวิธีและทักษะเฉพาะทางสำหรับการตรวจสอบความมั่นคงปลอดภัยของซอร์สโค้ด (SAST, Manual Review, Input Validation, Output Encoding, Auth และ Cryptography)
version: 1.0.0
---

# การตรวจสอบความมั่นคงปลอดภัยของซอร์สโค้ด (Secure Code Review)

## ภาพรวม

การตรวจสอบความมั่นคงปลอดภัยของซอร์สโค้ดช่วยให้ตรวจพบจุดอ่อนได้ตั้งแต่ระยะพัฒนา ทักษะนี้รวบรวมแนวทางการใช้เครื่องมือวิเคราะห์แบบสถิต (SAST) ควบคู่กับการตรวจทานด้วยผู้เชี่ยวชาญ

## ขอบเขตการตรวจทาน

1. **Input Validation**: การตรวจสอบชนิดข้อมูล ความยาว ขอบเขต และ Allowlist ของทุกข้อมูลนำเข้า
2. **Output Encoding**: การป้องกัน XSS ด้วย Context-Aware Output Encoding, CSP และ Security Headers
3. **Authentication & Authorization**: การจัดการ Session, รหัสผ่าน, RBAC และการตรวจสอบสิทธิ์ระดับ Object
4. **Cryptography & Secrets**: อัลกอริทึมเข้ารหัส, การจัดการคีย์, การสุ่มค่า และตรวจสอบไม่ให้มี Secret ฮาร์ดโค้ดในโค้ด

## วิธีการตรวจสอบ

### 1. การวิเคราะห์แบบสถิต (SAST)
```bash
# Semgrep
semgrep --config=auto .
semgrep --config=p/security-audit .

# SonarQube
sonar-scanner -Dsonar.projectKey=myproject -Dsonar.sources=.

# CodeQL
codeql database create database --language=java --source-root=.
codeql database analyze database security-and-quality.qls --format=sarif-latest
```

### 2. การตรวจทานฟังก์ชันที่มีความเสี่ยงสูง (Dangerous Sinks)
- **Python**: `eval()`, `exec()`, `pickle.loads()`, `os.system()`, `subprocess(..., shell=True)`
- **Java**: `Runtime.exec()`, `ProcessBuilder`, `ObjectInputStream.readObject()`, การต่อ SQL String
- **PHP**: `eval()`, `system()`, `exec()`, `passthru()`, `unserialize()`
- **JavaScript**: `innerHTML`, `dangerouslySetInnerHTML`, `eval()`

## รูปแบบการแก้ไขโค้ดที่ปลอดภัย

- **SQL**: ใช้ Parameterized Query / Prepared Statement แทนการต่อ String
- **XSS**: ใช้ `textContent` หรือไลบรารี Escape/Sanitize ที่เหมาะสมกับบริบท
- **OS Command**: ใช้ `subprocess.run([...], shell=False)` ร่วมกับ Allowlist แทน `os.system()`
- **Path Traversal**: ตรวจสอบ `CanonicalPath` ให้อยู่ภายใต้ Base Directory ที่กำหนดเท่านั้น
- **Secrets**: โหลดจาก Environment Variable หรือ Secret Manager แทนการฮาร์ดโค้ด

## รายการตรวจสอบ (Checklist)

- [ ] ตรวจสอบ Input Validation, Output Encoding และ SQL Parameterization ครบทุกจุดรับข้อมูล
- [ ] ตรวจสอบ Authentication, Session Management, RBAC และ Object-Level Authorization
- [ ] ตรวจสอบการใช้การเข้ารหัสที่ทันสมัยและไม่มี Secret/API Key ฝังใน Repository
- [ ] ตรวจสอบ Error Handling และ Logging ว่าไม่เปิดเผยข้อมูลลับ

## ข้อควรระวัง

- ควรใช้ SAST ควบคู่กับการตรวจทานด้วยมือ โดยเฉพาะด้าน Business Logic และ Authorization
- อัปเดตกฎการสแกนอย่างสม่ำเสมอและผสานเข้ากับ CI/CD Pipeline
