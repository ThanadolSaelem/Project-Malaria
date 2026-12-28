---
name: xxe-testing
description: ระเบียบวิธีและทักษะเฉพาะทางสำหรับการทดสอบช่องโหว่ XML External Entity (XXE) การตรวจจับ Blind XXE และแนวทางป้องกัน
version: 1.0.0
---

# การทดสอบช่องโหว่ XML External Entity (XXE)

## ภาพรวม

XXE (XML External Entity) คือช่องโหว่ที่เกิดขึ้นเมื่อ XML Parser เปิดใช้งานการประมวลผล DTD (Document Type Definition) และ External Entity กับข้อมูล XML ที่มาจากภายนอก ซึ่งอาจนำไปสู่การอ่านไฟล์ภายในระบบ, SSRF หรือภาวะ Denial of Service

## ตำแหน่งที่ควรตรวจสอบ

- API ที่รับ `application/xml` หรือ `text/xml` และบริการ SOAP
- ฟังก์ชันอัปโหลดหรือประมวลผลไฟล์ที่มีโครงสร้าง XML ภายใน เช่น `.svg`, `.docx`, `.xlsx`, `.pptx` และการนำเข้าข้อมูล (Data Import)

## วิธีการตรวจสอบ

1. **ตรวจสอบว่า Parser รองรับ DTD หรือไม่**: ทดสอบส่ง XML ที่มี Internal Entity อย่างง่าย (เช่น `<!DOCTYPE test [<!ENTITY x "xxe-check">]><root>&x;</root>`) เพื่อตรวจว่า Parser ประมวลผล DTD หรือปฏิเสธทันที
2. **ตรวจสอบ External Entity และ Blind XXE (OOB)**: ทดสอบอ้างอิง External Entity ไปยังเซิร์ฟเวอร์ทดสอบที่ควบคุมได้ (Collaborator / OOB Listener) เพื่อยืนยันว่า Parser พยายามเรียกออกไปยังทรัพยากรภายนอกหรือไม่
3. **ตรวจสอบไฟล์ Office/SVG**: ตรวจว่าเซิร์ฟเวอร์ประมวลผลไฟล์ XML ภายในไฟล์อัปโหลดด้วย Parser ที่ปิด DTD แล้วหรือไม่

## การยืนยันผลและบันทึกหลักฐาน

1. ยืนยันว่า XML Parser ประมวลผล DTD หรือ External Entity จริง (ผ่านการแทนค่า Entity หรือ OOB Callback)
2. ประเมินขอบเขตผลกระทบและบันทึกหลักฐาน Request/Response ผ่านเครื่องมือ `report_finding`

## แนวทางป้องกันและแก้ไข

1. **ปิดการใช้งาน DTD และ External Entities ใน XML Parser ทุกจุด**:
   ```java
   DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
   dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
   dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
   dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
   ```
2. **ใช้รูปแบบข้อมูลที่ปลอดภัยกว่า เช่น JSON** หากไม่มีความจำเป็นต้องใช้ XML
3. **ใช้ Parser เวอร์ชันล่าสุดและตรวจสอบ Schema (XSD)** ก่อนประมวลผลเอกสาร

## ข้อควรระวัง

- ดำเนินการเฉพาะในระบบที่ได้รับอนุญาตเท่านั้น
- หลีกเลี่ยงการทดสอบ Entity Expansion ขนาดใหญ่ (Billion Laughs) ที่อาจทำให้ระบบ Production หยุดทำงาน
