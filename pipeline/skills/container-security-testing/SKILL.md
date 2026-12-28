---
name: container-security-testing
description: ระเบียบวิธีและทักษะเฉพาะทางสำหรับการทดสอบความมั่นคงปลอดภัยของ Container และ Kubernetes (Image, Runtime, Dockerfile, RBAC และ NetworkPolicy)
version: 1.0.0
---

# การทดสอบความมั่นคงปลอดภัยของ Container (Container Security Testing)

## ภาพรวม

การทดสอบความมั่นคงปลอดภัยของ Container มุ่งเน้นการประเมินความเสี่ยงตั้งแต่ขั้นตอนการสร้าง Image การตั้งค่า Runtime ไปจนถึงระบบ Orchestration อย่าง Docker และ Kubernetes

## ขอบเขตการทดสอบ

1. **Image Security**: ช่องโหว่ใน Base Image, แพ็กเกจไลบรารี, การตั้งค่าใน Dockerfile และข้อมูลลับที่หลุดติดมากับ Image
2. **Runtime Security**: สิทธิ์ของ Container, การจำกัดทรัพยากร (CPU/Memory), การแยกเครือข่าย และการ Mount ระบบไฟล์
3. **Orchestration Security**: การตั้งค่า Kubernetes, ServiceAccount, RBAC และ NetworkPolicy

## การตรวจสอบ Docker

### การสแกน Image
```bash
# สแกนด้วย Trivy
trivy image nginx:latest
trivy image --input nginx.tar
trivy image --severity HIGH,CRITICAL nginx:latest

# รัน Docker Bench for Security
docker run --rm --net host --pid host --userns host --cap-add audit_control \
  -v /etc:/etc:ro -v /var/lib:/var/lib:ro -v /var/run/docker.sock:/var/run/docker.sock:ro \
  docker/docker-bench-security
```

### การตรวจทาน Dockerfile
ประเด็นความเสี่ยงที่พบบ่อย: ใช้ tag `:latest`, ไม่ระบุเวอร์ชันแพ็กเกจ, คัดลอกไฟล์ลับเข้า Image, ฮาร์ดโค้ดรหัสผ่านใน `ENV`, และรันด้วย `USER root`

แนวทางที่ปลอดภัย:
```dockerfile
FROM golang:1.22 AS builder
WORKDIR /app
COPY . .
RUN go build -o app

FROM alpine:3.20
RUN adduser -D appuser
COPY --from=builder /app/app /app/app
USER appuser
```

### การตรวจสอบ Runtime
```bash
docker ps --filter "label=privileged=true"
docker inspect container_name | grep -A 10 Mounts
docker network inspect network_name
docker stats --no-stream container_name
```

## การตรวจสอบ Kubernetes

### การตรวจการตั้งค่าคลัสเตอร์
```bash
kube-bench run
kube-bench run --targets master,node,etcd
kube-hunter --remote target-ip
```

### Pod Security Context ที่ปลอดภัย
```yaml
apiVersion: v1
kind: Pod
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    fsGroup: 2000
  containers:
  - name: app
    image: nginx
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      capabilities:
        drop:
        - ALL
```

### การตรวจสอบ RBAC และ NetworkPolicy
```bash
kubectl get roles --all-namespaces
kubectl get rolebindings --all-namespaces
kubectl get clusterroles
kubectl auth can-i --list --as=system:serviceaccount:default:sa-name
kubectl get networkpolicies --all-namespaces
kubectl describe networkpolicy policy-name -n namespace
```

## เครื่องมือเพิ่มเติม

- **Falco**: ตรวจจับพฤติกรรมผิดปกติระดับ Runtime
- **Snyk / Aqua**: สแกน Dockerfile, Image และไฟล์ IaC/Kubernetes Manifest

## รายการตรวจสอบ (Checklist)

- [ ] สแกนช่องโหว่ของ Base Image และ Dependencies
- [ ] ตรวจทาน Dockerfile และตรวจสอบว่าไม่มี Secret ฝังอยู่ใน Image หรือ Environment Variable
- [ ] ตรวจสอบว่าไม่ได้รันแบบ `privileged: true` หรือใช้ `root` โดยไม่จำเป็น
- [ ] ตรวจสอบการจำกัดทรัพยากร การ Mount Volume, RBAC และ Default-Deny NetworkPolicy

## ข้อควรระวัง

- ดำเนินการเฉพาะในคลัสเตอร์และสภาพแวดล้อมที่ได้รับอนุญาตเท่านั้น
- หลีกเลี่ยงการรันโหมด Active ที่กระทบความพร้อมใช้งานของ Production Cluster
