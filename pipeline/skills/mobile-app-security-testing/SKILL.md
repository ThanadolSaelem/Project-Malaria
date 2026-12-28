---
name: mobile-app-security-testing
description: ระเบียบวิธีและทักษะเฉพาะทางสำหรับการทดสอบความมั่นคงปลอดภัยของแอปพลิเคชันมือถือ (Android และ iOS) ทั้ง Static Analysis และ Dynamic Analysis ตามแนวทาง OWASP MASVS
version: 1.0.0
---

# การทดสอบความมั่นคงปลอดภัยของแอปพลิเคชันมือถือ (Mobile App Security Testing)

## ภาพรวม

การทดสอบความมั่นคงปลอดภัยของแอปพลิเคชันมือถือครอบคลุมการตรวจสอบทั้งแพลตฟอร์ม Android และ iOS ทั้งด้าน Static Analysis, Dynamic Analysis, การจัดเก็บข้อมูลลับ, การยืนยันตัวตน และความปลอดภัยของการสื่อสาร

## ขอบเขตการตรวจสอบ

1. **Application Security**: การทำ Code Obfuscation, การป้องกันการ Debug/Tampering และการตั้งค่า Build
2. **Data Security**: การเข้ารหัสข้อมูล การจัดการคีย์ การจัดเก็บข้อมูลที่ละเอียดอ่อนบนอุปกรณ์ และการจัดการ Log
3. **Authentication & Session Management**: กลไกยืนยันตัวตน การจัดการ Token, Biometric และอายุ Session
4. **Network & Communication Security**: การตั้งค่า TLS/SSL, การตรวจสอบใบรับรอง, Certificate Pinning และความมั่นคงปลอดภัยของ Backend API

## การทดสอบ Android

### Static Analysis
- ใช้ **Zword MCP** (`find_dex_methods`, `decompile_dex_method`, `android_resources`, `android_jni_binding`), **APKTool**, **JADX** หรือ **MobSF** เพื่อตรวจสอบ `AndroidManifest.xml`, สิทธิ์ (Permissions), Exported Components, โค้ด DEX/Java และ Native Library (`.so`)
- ตรวจสอบจุดเสี่ยงสำคัญ เช่น API Key/Secret ที่ฮาร์ดโค้ดไว้, การเก็บข้อมูลลับแบบ Plaintext ใน `SharedPreferences` หรือ SQLite และการตั้งค่า `TrustManager` ที่ยอมรับใบรับรองทั้งหมด

### Dynamic Analysis
- ใช้ **Frida** / **Objection** เพื่อตรวจสอบการทำงานของฟังก์ชันขณะรันไทม์ในเครื่องทดสอบ
- ตั้งค่า Proxy ผ่าน **Burp Suite** เพื่อตรวจสอบการสื่อสารกับ API และการบังคับใช้ TLS / Certificate Pinning

## การทดสอบ iOS

### Static Analysis
- ใช้ **Zword MCP** (`inspect_artifact`, `metadata`, `decompile`, `find_string`), **class-dump**, **otool** และ **MobSF** เพื่อตรวจสอบไฟล์ Mach-O, `Info.plist`, Objective-C/Swift metadata, สตริงลับ และ Entitlements
- ตรวจสอบการจัดเก็บข้อมูลลับใน `NSUserDefaults` แทน Keychain และการตั้งค่า App Transport Security (ATS)

### Dynamic Analysis
- ใช้ **Frida** และ **Burp Suite** ในสภาพแวดล้อมทดสอบเพื่อตรวจสอบการรับส่งข้อมูล การตรวจสอบใบรับรอง และพฤติกรรมขณะรันไทม์

## รายการตรวจสอบ (Checklist)

- [ ] ตรวจสอบการฮาร์ดโค้ด API Key, Token, รหัสผ่าน หรือ Encryption Key ในโค้ดและทรัพยากรของแอป
- [ ] ตรวจสอบการจัดเก็บข้อมูลลับบนเครื่อง (Android Keystore / iOS Keychain) และยืนยันว่าไม่มีข้อมูลลับหลุดลง System Log
- [ ] ตรวจสอบการบังคับใช้ TLS ที่ปลอดภัย การตรวจสอบ Certificate Chain และ Certificate Pinning
- [ ] ตรวจสอบ Exported Activities/Services/Providers, Deep Links, WebView และ Backend API Authorization

## แนวทางป้องกันและแก้ไข

1. **ไม่ฮาร์ดโค้ด Secret ในแอป**: จัดการสิทธิ์และคีย์ผ่าน Backend API และระบบ Key Management
2. **จัดเก็บข้อมูลอย่างปลอดภัย**: ใช้ Android Keystore / EncryptedSharedPreferences และ iOS Keychain พร้อมกำหนดระดับการปกป้องที่เหมาะสม
3. **ป้องกันการสื่อสาร**: บังคับใช้ TLS 1.2+, ตรวจสอบ Certificate Chain อย่างเข้มงวด และพิจารณาใช้ Certificate Pinning
4. **ปิด Debug Mode และกรอง Log** ก่อนเผยแพร่แอปพลิเคชันขึ้น Production

## ข้อควรระวัง

- ดำเนินการเฉพาะกับแอปพลิเคชันและสภาพแวดล้อมทดสอบที่ได้รับอนุญาตเท่านั้น
- ปกป้องข้อมูลส่วนบุคคลของผู้ใช้งานและปฏิบัติตามกฎหมายที่เกี่ยวข้อง
