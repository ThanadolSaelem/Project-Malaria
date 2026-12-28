---
name: deserialization-testing
description: ระเบียบวิธีและทักษะเฉพาะทางสำหรับการตรวจสอบช่องโหว่ Insecure Deserialization (Java, PHP, Python และ .NET) รวมถึงแนวทางป้องกัน
version: 1.0.0
---

# การตรวจสอบช่องโหว่ Insecure Deserialization

## ภาพรวม

Insecure Deserialization เกิดขึ้นเมื่อแอปพลิเคชันแปลงข้อมูลที่ผ่านการ Serialize จากแหล่งที่ไม่น่าเชื่อถือกลับมาเป็น Object โดยไม่มีการตรวจสอบชนิดคลาสหรือความถูกต้องของข้อมูล ซึ่งอาจส่งผลให้เกิดการเรียกใช้งานโค้ดโดยไม่ได้รับอนุญาตหรือภาวะ Denial of Service (DoS)

## รูปแบบที่พบบ่อยตามแพลตฟอร์ม

- **Java**: Java Native Serialization, Jackson, Fastjson, XStream, Apache Commons Collections
- **PHP**: `unserialize()`
- **Python**: `pickle`, `yaml.load()` (ไม่ปลอดภัยหากไม่ใช้ `SafeLoader`)
- **.NET**: `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`

## วิธีการตรวจสอบ

### 1. สังเกตลายเซ็นข้อมูล Serialized
- **Java**: ไบต์ขึ้นต้น `AC ED 00 05` (Hex) หรือ `rO0` (Base64)
- **PHP**: รูปแบบ `O:8:"stdClass":...` หรือ `a:2:{s:4:"test";s:4:"data";}`
- **Python Pickle**: ไบต์ขึ้นต้น `\x80\x03` หรือ `\x80\x04`

### 2. ตำแหน่งที่ควรตรวจสอบ
Cookie, Session Storage, API Parameters, ไฟล์อัปโหลด, Cache และ Message Queue

### 3. การประเมินความเสี่ยงตามภาษา
- **Java**: ตรวจสอบเวอร์ชันไลบรารีใน Classpath (เช่น Commons Collections, Spring, Jackson polymorphic typing) และตรวจว่ามีการเปิดใช้งาน ObjectInputFilter หรือไม่
- **PHP**: ตรวจทานโค้ดที่มีการเรียก `unserialize()` กับข้อมูลจากผู้ใช้งาน รวมถึง Magic Methods (`__destruct()`, `__wakeup()`, `__toString()`, `__call()`)
- **Python**: ตรวจสอบการใช้ `pickle.loads()` หรือ `yaml.load()` กับข้อมูลภายนอก

## การยืนยันผลและบันทึกหลักฐาน

1. ยืนยันจุดรับข้อมูลที่ส่งเข้ากระบวนการ Deserialization โดยไม่ผ่านการตรวจสอบลายเซ็นหรือ Allowlist
2. ระบุรูปแบบข้อมูล ไลบรารีที่เกี่ยวข้อง และระดับผลกระทบที่ยืนยันได้จริง
3. บันทึกหลักฐานผ่านเครื่องมือ `report_finding` พร้อมแนวทางแก้ไขเชิงโครงสร้าง

## แนวทางป้องกันและแก้ไข

1. **หลีกเลี่ยงการ Deserialize ข้อมูลที่ไม่น่าเชื่อถือ**: เปลี่ยนไปใช้รูปแบบข้อมูลเชิงโครงสร้างที่ปลอดภัย เช่น JSON ร่วมกับ Schema Validation
2. **บังคับใช้ Class Allowlist และ ObjectInputFilter**: อนุญาตเฉพาะคลาสที่กำหนดไว้ชัดเจนเท่านั้น
3. **ปิด Polymorphic Deserialization ที่ไม่จำเป็น**: เช่น ไม่เปิด `enableDefaultTyping()` ใน Jackson และใช้ `yaml.safe_load()` ใน Python
4. **ลงลายเซ็นดิจิทัล (HMAC / Integrity Check)**: ตรวจสอบความครบถ้วนของข้อมูลก่อน Deserialize เสมอ
5. **แยกสิทธิ์และเฝ้าระวัง**: ใช้หลัก Least Privilege และบันทึก Log เมื่อเกิดความผิดพลาดในการ Deserialize

## ข้อควรระวัง

- ดำเนินการเฉพาะในสภาพแวดล้อมที่ได้รับอนุญาตเท่านั้น
- ตรวจสอบเวอร์ชันของ Dependency ในระบบเป้าหมายก่อนประเมินผลกระทบ
