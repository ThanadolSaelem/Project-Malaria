---
name: security-automation
description: ระเบียบวิธีและทักษะเฉพาะทางสำหรับการออกแบบระบบอัตโนมัติด้านความมั่นคงปลอดภัย (DevSecOps, CI/CD Security Gates, Automated Scanning และ SOAR)
version: 1.0.0
---

# ระบบอัตโนมัติด้านความมั่นคงปลอดภัย (Security Automation)

## ภาพรวม

การนำระบบอัตโนมัติมาใช้ในงานความมั่นคงปลอดภัยช่วยเพิ่มความรวดเร็ว ความสม่ำเสมอ และลดความผิดพลาดจากการปฏิบัติงานซ้ำซ้อน ครอบคลุมตั้งแต่ CI/CD Security Gates, การสแกนช่องโหว่ตามรอบเวลา, การตรวจ Compliance ไปจนถึงการตอบสนองเหตุการณ์อัตโนมัติ (SOAR)

## สถานการณ์หลักที่ควรทำระบบอัตโนมัติ

1. **Automated Vulnerability Scanning**: สแกนช่องโหว่ตามกำหนดเวลา ผสานเข้า CI/CD วิเคราะห์ผลและออกรายงานอัตโนมัติ
2. **Automated Security Testing**: ผสาน SAST, SCA, DAST และ Regression Test ในกระบวนการพัฒนาซอฟต์แวร์
3. **Automated Incident Response (SOAR)**: เชื่อมโยง SIEM เพื่อตรวจจับ แจ้งเตือน กักกันเบื้องต้น และเก็บหลักฐานอัตโนมัติ
4. **Automated Compliance Checking**: ตรวจสอบค่าคอนฟิกและนโยบายความมั่นคงปลอดภัยบน Cloud และ Infrastructure อย่างต่อเนื่อง

## ตัวอย่างการผสานเข้ากับ CI/CD

### GitHub Actions
```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Snyk
        uses: snyk/actions/node@master
        env:
          SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
      - name: Run SonarQube
        uses: sonarsource/sonarqube-scan-action@master
        env:
          SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}
```

### การเชื่อมโยง API ของเครื่องมือสแกนและ SIEM
- ใช้ REST API ของ Vulnerability Scanner (เช่น Nessus / OpenVAS / OWASP ZAP) เพื่อสั่งสแกนและดึงผลลัพธ์เข้าระบบติดตามงาน
- ใช้ API ของ Splunk / Elasticsearch เพื่อสืบค้นเหตุการณ์ความรุนแรงสูงและส่งแจ้งเตือนพร้อมข้อมูลประกอบไปยัง SOC

## แนวทาง Best Practice

1. **ออกแบบ Workflow ชัดเจน**: กำหนดเงื่อนไข Trigger, Exception Handling และขีดจำกัดความถี่เพื่อป้องกัน Alert Storm
2. **จัดการสิทธิ์และ Secret อย่างปลอดภัย**: ใช้ Service Account สิทธิ์ต่ำสุด (Least Privilege) และเก็บ API Key ใน Secret Vault
3. **ตรวจสอบและทบทวนสม่ำเสมอ**: บันทึก Audit Log ของการทำงานอัตโนมัติ และทบทวนกฎเพื่อลด False Positive

## ข้อควรระวัง

- ทดสอบสคริปต์และ Playbook อัตโนมัติในสภาพแวดล้อม Staging ก่อนเปิดใช้งานกับ Production
- มีกลไกอนุมัติจากเจ้าหน้าที่ (Human-in-the-Loop) สำหรับคำสั่งที่อาจกระทบความพร้อมใช้งานของระบบ
