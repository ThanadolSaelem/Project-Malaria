---
name: cloud-security-audit
description: ระเบียบวิธีและทักษะเฉพาะทางสำหรับการตรวจสอบความมั่นคงปลอดภัยบนระบบ Cloud (AWS, Azure และ GCP) ครอบคลุม IAM, เครือข่าย, ข้อมูล และ Compliance
version: 1.0.0
---

# การตรวจสอบความมั่นคงปลอดภัยบนระบบ Cloud (Cloud Security Audit)

## ภาพรวม

การตรวจสอบความมั่นคงปลอดภัยบนระบบ Cloud มีเป้าหมายเพื่อประเมินความเสี่ยงของการตั้งค่าและการควบคุมสิทธิ์บนสภาพแวดล้อม Cloud หลัก ได้แก่ AWS, Azure และ GCP

## ขอบเขตการตรวจสอบ

1. **Identity and Access Management (IAM)**: นโยบาย IAM, สิทธิ์ผู้ใช้งาน, สิทธิ์ Role และการจัดการ Access Key
2. **Network Security**: Security Group, Network ACL, การตั้งค่า VPC และการเข้ารหัสทราฟฟิก
3. **Data Security**: การเข้ารหัสข้อมูล (At Rest / In Transit), การจัดการ Key, นโยบายสำรองข้อมูล และการจำแนกชั้นข้อมูล
4. **Compliance & Logging**: กรอบมาตรฐาน Compliance, Audit Log, การแจ้งเตือน (Monitoring/Alerting) และแผนรับมือเหตุการณ์

## การตรวจสอบ AWS

### IAM
```bash
aws iam list-users
aws iam list-policies
aws iam list-user-policies --user-name username
aws iam list-attached-user-policies --user-name username
aws iam list-role-policies --role-name rolename
```
ประเด็นที่พบบ่อย: สิทธิ์เกินความจำเป็น, Access Key ที่ไม่ได้ใช้งาน, นโยบายรหัสผ่านอ่อนแอ และไม่ได้เปิดใช้งาน MFA

### S3 Storage
```bash
aws s3 ls
aws s3api get-bucket-policy --bucket bucketname
aws s3api get-bucket-acl --bucket bucketname
aws s3api get-bucket-encryption --bucket bucketname
```
ประเด็นที่พบบ่อย: เปิดสิทธิ์ Public Access, ไม่ได้เปิด Encryption, ไม่ได้เปิด Versioning และไม่ได้เปิด Access Logging

### Security Groups และ CloudTrail
```bash
aws ec2 describe-security-groups
aws ec2 describe-security-groups --group-ids sg-xxx
aws cloudtrail describe-trails
aws cloudtrail get-trail-status --name trailname
```

## การตรวจสอบ Azure

```bash
az account list
az group list
az network nsg list
az network nsg rule list --nsg-name nsgname --resource-group rgname
az storage account list
az storage account show --name accountname --resource-group rgname
```

## การตรวจสอบ GCP

```bash
gcloud projects list
gcloud projects get-iam-policy project-id
gcloud compute instances list
gcloud compute firewall-rules list
gsutil ls
gsutil iam get gs://bucketname
```

## เครื่องมือตรวจสอบอัตโนมัติ

```bash
# Scout Suite
scout aws
scout azure
scout gcp

# Prowler
prowler -c check11,check12,check13
prowler

# CloudSploit
cloudsploit scan aws
cloudsploit scan azure
```

## รายการตรวจสอบ (Checklist)

- [ ] ตรวจสอบสิทธิ์ผู้ใช้งาน Role, Access Key, นโยบายรหัสผ่าน และ MFA
- [ ] ตรวจสอบกฎ Security Group / NSG / Firewall (โดยเฉพาะ `0.0.0.0/0`), VPC และ Network ACL
- [ ] ตรวจสอบการเข้ารหัสข้อมูลทั้ง At Rest และ In Transit รวมถึงระบบจัดการ Key (KMS)
- [ ] ตรวจสอบการเปิดใช้งานและเก็บรักษา Audit Log (CloudTrail / Azure Monitor / Cloud Audit Logs) พร้อมการแจ้งเตือน

## แนวทางแก้ไขปัญหาที่พบบ่อย

1. **สิทธิ์เกินความจำเป็น**: บังคับใช้หลัก Least Privilege ทบทวนสิทธิ์สม่ำเสมอ และใช้ IAM Policy Simulator
2. **ทรัพยากรเปิดสาธารณะ**: ปิด Public Access ของ Bucket/ฐานข้อมูล และจำกัดการเข้าถึงผ่าน Private Network
3. **ข้อมูลไม่เข้ารหัส**: เปิด Encryption ทั้ง Storage และ TLS/SSL พร้อมจัดการคีย์ผ่าน KMS
4. **ขาด Audit Log**: เปิดบันทึก Audit Log กำหนดระยะเวลาเก็บรักษา และเชื่อมระบบแจ้งเตือนเหตุผิดปกติ

## ข้อควรระวัง

- ดำเนินการเฉพาะในบัญชี Cloud ที่ได้รับอนุญาตเท่านั้น
- หลีกเลี่ยงคำสั่งที่เปลี่ยนแปลงค่าคอนฟิกบนสภาพแวดล้อม Production โดยไม่ได้รับอนุมัติ
