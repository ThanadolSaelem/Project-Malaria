---
name: api-security-testing
description: ระเบียบวิธีและทักษะเฉพาะทางสำหรับการทดสอบความมั่นคงปลอดภัยของ API (Authentication, Authorization, Input Validation, Business Logic และ Rate Limiting)
version: 1.0.0
---

# การทดสอบความมั่นคงปลอดภัยของ API (API Security Testing)

## ภาพรวม

การทดสอบความมั่นคงปลอดภัยของ API เป็นขั้นตอนสำคัญในการยืนยันความแข็งแรงของส่วนเชื่อมต่อระบบ ทักษะนี้รวบรวมระเบียบวิธี เครื่องมือ และแนวทาง Best Practice สำหรับการประเมิน API ในสภาพแวดล้อมที่ได้รับอนุญาต

## ขอบเขตการทดสอบ

### 1. การยืนยันตัวตนและการกำหนดสิทธิ์ (Authentication & Authorization)

**รายการตรวจสอบ:**
- การตรวจสอบความถูกต้องของ Token
- การจัดการ Token ที่หมดอายุ
- การควบคุมสิทธิ์การเข้าถึง (Access Control)
- การตรวจสอบสิทธิ์ตามบทบาท (RBAC)

### 2. การตรวจสอบข้อมูลนำเข้า (Input Validation)

**รายการตรวจสอบ:**
- การตรวจสอบชนิดข้อมูลของพารามิเตอร์
- การจำกัดความยาวของข้อมูล
- การจัดการอักขระพิเศษ
- การป้องกัน SQL Injection
- การป้องกัน XSS

### 3. ตรรกะทางธุรกิจ (Business Logic)

**รายการตรวจสอบ:**
- การตรวจสอบลำดับ Workflow
- การเปลี่ยนสถานะของรายการ (State Transition)
- การควบคุมการทำงานพร้อมกัน (Concurrency Control)
- การบังคับใช้กฎทางธุรกิจ

### 4. การจัดการข้อผิดพลาด (Error Handling)

**รายการตรวจสอบ:**
- การรั่วไหลของข้อความแสดงข้อผิดพลาด
- การเปิดเผย Stack Trace
- การเปิดเผยข้อมูลที่ละเอียดอ่อน

## วิธีการทดสอบ

### 1. การค้นหา API Endpoint (API Discovery)

```bash
# สแกนเส้นทาง API ด้วย Wordlist
gobuster dir -u https://target.com -w api-wordlist.txt

# ตรวจสอบแบบ Passive ผ่าน Proxy
# ใช้งานแอปพลิเคชันตามปกติและสังเกตการเรียก API

# วิเคราะห์ไฟล์ JavaScript
# ค้นหาการประกาศ API Endpoint และพารามิเตอร์
```

### 2. การทดสอบการยืนยันตัวตน (Authentication Testing)

**การทดสอบ Token:**
```http
# ทดสอบ Token ที่ไม่ถูกต้อง
GET /api/user
Authorization: Bearer invalid_token

# ทดสอบ Token ที่หมดอายุ
GET /api/user
Authorization: Bearer expired_token

# ทดสอบโดยไม่ส่ง Token
GET /api/user
```

**การทดสอบ JWT:**
```bash
# ตรวจสอบโครงสร้างและ Header ของ JWT
python jwt_tool.py <JWT_TOKEN>

# ทดสอบ Algorithm Confusion
python jwt_tool.py <JWT_TOKEN> -X a

# ตรวจสอบความแข็งแรงของ Secret Key
python jwt_tool.py <JWT_TOKEN> -C -d wordlist.txt
```

### 3. การทดสอบการกำหนดสิทธิ์ (Authorization Testing)

**สิทธิ์แนวนอน (Horizontal Privilege / BOLA):**
```http
# ผู้ใช้งาน A เรียกดูทรัพยากรของผู้ใช้งาน B
GET /api/user/123
Authorization: Bearer user_a_token

# ระบบควรปฏิเสธด้วยรหัส 403 Forbidden
```

**สิทธิ์แนวตั้ง (Vertical Privilege / BFLA):**
```http
# ผู้ใช้งานทั่วไปเรียก Endpoint ของผู้ดูแลระบบ
GET /api/admin/users
Authorization: Bearer user_token

# ระบบควรปฏิเสธด้วยรหัส 403 Forbidden
```

### 4. การทดสอบ Input Validation

**SQL Injection:**
```http
POST /api/search
{
  "query": "test' OR '1'='1"
}
```

**Command Injection:**
```http
POST /api/execute
{
  "command": "127.0.0.1; id"
}
```

**XXE:**
```http
POST /api/parse
Content-Type: application/xml

<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hosts">]>
<foo>&xxe;</foo>
```

### 5. การทดสอบการจำกัดอัตราการเรียกใช้งาน (Rate Limiting)

```python
import requests

for i in range(100):
    response = requests.get('https://target.com/api/endpoint')
    print(f"Request {i}: {response.status_code}")
```

## เครื่องมือที่ใช้งาน

### Postman
1. นำเข้าเอกสาร OpenAPI / Swagger
2. กำหนดค่า Authentication
3. สร้างชุด Test Case สำหรับแต่ละ Endpoint
4. รันการทดสอบอัตโนมัติ

### Burp Suite
1. กำหนดขอบเขต API Endpoint
2. ตั้งค่า Session และ Authentication
3. รันการตรวจสอบแบบ Active / Passive
4. วิเคราะห์ผลตอบกลับและบันทึกหลักฐาน

### OWASP ZAP
```bash
zap-cli quick-scan --self-contained \
  --start-options '-config api.disablekey=true' \
  http://target.com/api
```

### REST-Attacker
```bash
rest-attacker scan openapi.yaml
```

## ช่องโหว่ที่พบบ่อย

1. **Authentication Bypass**: การสร้าง Token ที่อ่อนแอ, คาดเดาได้ หรือไม่ตรวจสอบลายเซ็นดิจิทัล
2. **Privilege Escalation / IDOR**: การอ้างอิง Object ID โดยตรงโดยไม่ตรวจสอบความเป็นเจ้าของทรัพยากร
3. **Information Disclosure**: ข้อความ Error ละเอียดเกินจำเป็น, Stack Trace หรือข้อมูลภายในหลุดออกมา
4. **Injection Vulnerabilities**: SQL Injection, NoSQL Injection, Command Injection และ XXE
5. **Business Logic Flaws**: การปรับแก้ราคา, การข้ามขีดจำกัดจำนวน และการแก้ไขสถานะโดยไม่ได้รับอนุญาต

## รายการตรวจสอบ (Checklist)

### การยืนยันตัวตน
- [ ] ตรวจสอบความถูกต้องของ Token
- [ ] ตรวจสอบการหมดอายุและการเพิกถอน Token
- [ ] ตรวจสอบความแข็งแรงของ Token
- [ ] ตรวจสอบการป้องกัน Token Replay

### การกำหนดสิทธิ์
- [ ] ทดสอบสิทธิ์แนวนอน (BOLA / IDOR)
- [ ] ทดสอบสิทธิ์แนวตั้ง (BFLA)
- [ ] ตรวจสอบสิทธิ์ตามบทบาท (RBAC)
- [ ] ตรวจสอบการควบคุมการเข้าถึงทรัพยากร

### Input Validation และ Error Handling
- [ ] ทดสอบ SQL Injection, XSS, Command Injection, XXE และ Parameter Pollution
- [ ] ตรวจสอบลำดับ Workflow, State Transition และ Concurrency Control
- [ ] ตรวจสอบว่า Error Response ไม่เปิดเผย Stack Trace หรือข้อมูลระบบภายใน

## แนวทางป้องกันและแก้ไข

1. **Authentication**: ใช้ Token ที่สุ่มอย่างปลอดภัย รองรับ Token Refresh และตรวจสอบลายเซ็นทุกคำขอ
2. **Authorization**: บังคับใช้ RBAC ตรวจสอบความเป็นเจ้าของทรัพยากรฝั่งเซิร์ฟเวอร์ และยึดหลัก Least Privilege
3. **Input Validation**: ตรวจสอบชนิดข้อมูล ความยาว และใช้ Allowlist
4. **Error Handling**: ตอบกลับด้วยรูปแบบข้อผิดพลาดมาตรฐานโดยไม่เปิดเผยรายละเอียดภายใน พร้อมบันทึก Audit Log
5. **Rate Limiting**: กำหนด Rate Limit ต่อผู้ใช้งาน/IP เพื่อป้องกัน Brute Force และตรวจจับทราฟฟิกผิดปกติ

## ข้อควรระวัง

- ดำเนินการเฉพาะในระบบและขอบเขตที่ได้รับอนุญาตเป็นลายลักษณ์อักษรเท่านั้น
- หลีกเลี่ยงการทดสอบที่ส่งผลกระทบต่อเสถียรภาพของ API ในระบบจริง
- ตรวจสอบความแตกต่างของแต่ละเวอร์ชัน API และควบคุมอัตราการส่งคำขออย่างเหมาะสม
