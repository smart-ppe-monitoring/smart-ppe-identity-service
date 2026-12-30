# smart-ppe-identity-service

[English](./README.md) | **Tiếng Việt**

Microservice Quản lý Danh tính, Phân quyền (IAM) và Quản trị Nền tảng (`:9999`) của hệ thống **Smart PPE Monitoring**, sử dụng **Node.js**, **Express**, **TypeScript**, **Prisma**, **PostgreSQL (`ppe_identity_db`)** và **Redis**.

> Thuộc tổ chức [`smart-ppe-monitoring`](https://github.com/smart-ppe-monitoring). Xem [ADR-001: Decentralized RS256 JWKS & Distributed Revocation](https://github.com/smart-ppe-monitoring/smart-ppe-infra/blob/develop/docs/adr/001-decentralized-rs256-jwks-and-revocation.md).

---

## Trách nhiệm Chính

- **Xác thực Bất đối xứng (RS256 + RFC 7517 JWKS):** Ký Access Token (15 phút) bằng khóa RSA 2048-bit (loại bỏ hoàn toàn HS256) và cung cấp `/.well-known/jwks.json` để các dịch vụ vệ tinh xác thực offline.
- **Quản lý Phiên & Thu hồi Phân tán:** Xoay vòng Refresh Token kèm phát hiện tái sử dụng trái phép, quản lý phiên/thiết bị và thu hồi tức thì qua Redis (`auth:revoked_before:*`, `auth:role_revoked_before:*`) + Kafka (`ppe.auth.revocation_event`).
- **RBAC Động (59 Quyền hạn):** Gồm các vai trò lõi (`ADMIN`, `SAFETY_MANAGER`, `SAFETY_OFFICER`, `USER`) cùng hỗ trợ vai trò tùy chỉnh (như `DEMO_VIEWER` chỉ xem), chặn leo thang đặc quyền và khóa phạm vi quyền cho API Key.
- **Bảo mật Tài khoản & OAuth:** Xác thực 2 bước TOTP kèm khóa tài khoản sau 5 lần sai (`423`), Google OAuth kiểm tra `aud`, Cloudflare Turnstile, giới hạn độ dài mật khẩu (`128`), bắt buộc đổi mật khẩu tạm và xóa mềm Tombstone hỗ trợ khôi phục.
- **Quản trị Hệ thống:** Cấu hình hệ thống & feature flags (che bí mật), chế độ bảo trì (`FULL` / `READ_ONLY`), Audit Logs bất biến liên dịch vụ và các tác vụ Cron có khóa phân tán Redis.

---

## Cài đặt & Kiểm thử Cục bộ

```bash
pnpm install
cp .env.example .env

# Tạo cặp khóa RSA 2048-bit cho môi trường dev (không commit thư mục keys/)
openssl genrsa -out keys/private.key.pem 2048
openssl rsa -in keys/private.key.pem -pubout -out keys/public.key.pem

pnpm run prisma:generate
pnpm run db:migrate:deploy
pnpm run db:seed
pnpm dev
```

### Lệnh Kiểm tra

```bash
pnpm exec tsc --noEmit
pnpm run build
pnpm test
```
