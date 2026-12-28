---
name: xss-testing
description: ระเบียบวิธีและทักษะเฉพาะทางสำหรับการทดสอบช่องโหว่ Cross-Site Scripting (Reflected, Stored และ DOM-Based XSS) และแนวทางป้องกัน
version: 1.0.0
---

# การทดสอบช่องโหว่ Cross-Site Scripting (XSS)

## ภาพรวม

Cross-Site Scripting (XSS) คือช่องโหว่ที่เปิดโอกาสให้โค้ด JavaScript จากภายนอกถูกประมวลผลภายในเบราว์เซอร์ของผู้ใช้งานภายใต้ Origin ของเว็บไซต์เป้าหมาย แบ่งเป็น 3 ประเภทหลัก ได้แก่ Reflected XSS, Stored XSS และ DOM-Based XSS

## ประเภทของ XSS

1. **Reflected XSS**: ข้อมูลนำเข้าจากคำขอ (เช่น URL Query หรือพารามิเตอร์) ถูกสะท้อนกลับในหน้าเว็บโดยไม่ผ่าน Output Encoding
2. **Stored XSS**: ข้อมูลถูกบันทึกไว้บนเซิร์ฟเวอร์ (เช่น ฐานข้อมูล คอมเมนต์ โปรไฟล์) และถูกประมวลผลเมื่อผู้ใช้งานรายอื่นเปิดดูหน้าเว็บนั้น
3. **DOM-Based XSS**: โค้ด JavaScript ฝั่ง Client นำข้อมูลจากแหล่งที่ไม่ปลอดภัย (เช่น `location.hash`, `location.search`) ไปเขียนลง Sink อันตราย (เช่น `innerHTML`, `document.write`) โดยตรง

## วิธีการตรวจสอบ

1. **ตรวจสอบบริบทการแสดงผล (Context Analysis)**: ส่งค่า Marker ที่ปลอดภัยเพื่อตรวจดูว่าค่าสะท้อนกลับมาในบริบทใด (HTML Body, HTML Attribute, JavaScript String, URL/href) และอักขระ `<`, `>`, `"`, `'` ถูก Encode หรือไม่
2. **ตรวจสอบการประมวลผลที่ปลอดภัย (Benign PoC)**: ทดสอบด้วยตัวพิสูจน์ผลที่ไม่ก่อความเสียหาย เช่น การแสดงผล `document.domain` หรือ `console.log` ในบัญชีทดสอบ
3. **ตรวจสอบ DOM Sinks และ CSP**: ตรวจดูใน Browser DevTools ว่ามีการกำหนด Content-Security-Policy (CSP) และ Flag `HttpOnly` บน Session Cookie หรือไม่

## เครื่องมือที่ใช้งาน

- **dalfox**: `dalfox url "http://target.com/page?q=test"`
- **Burp Suite Repeater / Scanner** และ **Browser DevTools**

## การยืนยันผลและบันทึกหลักฐาน

1. ยืนยันประเภทของ XSS (Reflected / Stored / DOM), พารามิเตอร์ และบริบทการแสดงผล
2. ประเมินผลกระทบจริงร่วมกับสถานะ `HttpOnly` และนโยบาย `CSP`
3. บันทึก PoC และหลักฐานผ่านเครื่องมือ `report_finding`

## แนวทางป้องกันและแก้ไข

1. **Context-Aware Output Encoding**: เข้ารหัสข้อมูลก่อนแสดงผลให้ตรงกับบริบท (HTML, Attribute, JavaScript, URL)
2. **หลีกเลี่ยง Dangerous DOM Sinks**: ใช้ `textContent` แทน `innerHTML` หรือใช้ไลบรารี Sanitize มาตรฐาน เช่น DOMPurify
3. **กำหนด Content-Security-Policy (CSP)** ที่เข้มงวด (หลีกเลี่ยง `unsafe-inline` / `unsafe-eval`)
4. **ตั้งค่า Cookie Flags**: กำหนด `HttpOnly`, `Secure` และ `SameSite` ให้กับ Session Cookie เสมอ
