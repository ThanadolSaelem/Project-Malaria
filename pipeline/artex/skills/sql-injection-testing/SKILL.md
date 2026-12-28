---
name: sql-injection-testing
description: ระเบียบวิธีและทักษะเฉพาะทางสำหรับการทดสอบช่องโหว่ SQL Injection (Error-Based, Boolean-Blind, Time-Based, Union-Based) และแนวทางป้องกัน
version: 1.0.0
---

# การทดสอบช่องโหว่ SQL Injection

## ภาพรวม

SQL Injection คือช่องโหว่ที่เกิดขึ้นเมื่อแอปพลิเคชันนำข้อมูลจากผู้ใช้งานมาต่อข้อความเข้ากับคำสั่ง SQL โดยตรงโดยไม่ใช้ Parameterized Query ทักษะนี้ครอบคลุมขั้นตอนการตรวจจับ การยืนยันผลอย่างปลอดภัย และมาตรการแก้ไข

## วิธีการทดสอบ

### 1. ระบุจุดรับข้อมูล (Input Vectors)
ตรวจสอบทุกพารามิเตอร์ที่ส่งเข้าเซิร์ฟเวอร์ ได้แก่ URL Query, POST Body, JSON/XML Payload, HTTP Headers และ Cookie โดยเฉพาะพารามิเตอร์อย่าง `id`, `search`, `filter`, `sort`, `order`

### 2. การตรวจจับพื้นฐาน
- **Syntax / Error-Based**: ทดสอบอักขระ `'` หรือ `"` เพื่อสังเกตข้อความ Error จากฐานข้อมูล
- **Boolean-Based Blind**: เปรียบเทียบผลตอบกลับระหว่างเงื่อนไขจริงและเท็จ เช่น `' AND '1'='1` เทียบกับ `' AND '1'='2`
- **Time-Based Blind**: ตรวจสอบระยะเวลาตอบกลับที่แตกต่างอย่างมีนัยสำคัญ เช่น `' AND SLEEP(5)--` (MySQL) หรือ `pg_sleep(5)` (PostgreSQL)
- **Union-Based**: ทดสอบจำนวนคอลัมน์ด้วย `ORDER BY` หรือ `' UNION SELECT NULL--`

### 3. การระบุชนิดฐานข้อมูล (DBMS Fingerprinting)
ตรวจสอบความแตกต่างของฟังก์ชันเวอร์ชัน เช่น `@@version` (MySQL/MSSQL), `version()` (PostgreSQL) และ `v$version` (Oracle)

## เครื่องมือที่ใช้งาน

### sqlmap
```bash
# ตรวจสอบพารามิเตอร์ GET
sqlmap -u "http://target.com/page?id=1" --batch

# ตรวจสอบพารามิเตอร์ POST
sqlmap -u "http://target.com/page" --data="id=1" --method=POST --batch

# ระบุชนิด DBMS เพื่อลดทราฟฟิกที่ไม่จำเป็น
sqlmap -u "http://target.com/page?id=1" --dbms=mysql --current-db --batch
```

### การทดสอบด้วยมือ
ใช้ Burp Suite Repeater ประกอบการตรวจสอบความแข็งแรงของตัวกรอง (เช่น การเข้ารหัส URL, คอมเมนต์ `/**/`, และการเว้นวรรค)

## การยืนยันผลและบันทึกหลักฐาน

1. ยืนยันด้วยหลักฐานที่ทำซ้ำได้จริง (เช่น ผลต่าง Boolean/Time-Based หรือชื่อฐานข้อมูล/เวอร์ชันแบบอ่านอย่างเดียว)
2. ประเมินผลกระทบต่อความลับและความถูกต้องของข้อมูล
3. บันทึก Request/Response และ PoC ผ่านเครื่องมือ `report_finding`

## แนวทางป้องกันและแก้ไข

1. **ใช้ Parameterized Query / Prepared Statement ทุกคำสั่ง SQL** และหลีกเลี่ยงการต่อ String
2. **ใช้ ORM อย่างปลอดภัย** (ระวังเมธอด raw query)
3. **ตรวจสอบ Input ด้วย Allowlist** สำหรับส่วนที่ไม่สามารถทำ Parameterize ได้ เช่น ชื่อคอลัมน์ในการ `ORDER BY`
4. **ยึดหลัก Least Privilege** สำหรับบัญชีเชื่อมต่อฐานข้อมูล และปิดการแสดง Database Error ต่อผู้ใช้งาน

## ข้อควรระวัง

- ดำเนินการเฉพาะในขอบเขตที่ได้รับอนุญาตเป็นลายลักษณ์อักษรเท่านั้น
- ห้ามใช้คำสั่งที่แก้ไขหรือทำลายข้อมูล เช่น `DROP`, `DELETE`, `UPDATE` ในการทดสอบ
