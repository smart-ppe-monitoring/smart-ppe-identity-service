# smart-ppe-identity-service

**English** | [Tiếng Việt](./README.vi.md)

Identity & Access Management (IAM) and platform administration microservice (`:9999`) for **Smart PPE Monitoring**, built with **Node.js**, **Express**, **TypeScript**, **Prisma**, **PostgreSQL (`ppe_identity_db`)**, and **Redis**.

> Part of [`smart-ppe-monitoring`](https://github.com/smart-ppe-monitoring). See [ADR-001: Decentralized RS256 JWKS & Distributed Revocation](https://github.com/smart-ppe-monitoring/smart-ppe-infra/blob/develop/docs/adr/001-decentralized-rs256-jwks-and-revocation.md) and [ADR-005: Defense-in-Depth Security Hardening](https://github.com/smart-ppe-monitoring/smart-ppe-infra/blob/develop/docs/adr/005-defense-in-depth-security-hardening.md).

---

## Core Responsibilities

- **Asymmetric Authentication (RS256 + RFC 7517 JWKS):** Issues 15-minute access tokens signed with an RSA 2048-bit private key (no HS256 fallback) and publishes `/.well-known/jwks.json` so satellite services verify tokens offline without calling Identity Service.
- **Session Lifecycle & Distributed Revocation:** Rotating refresh tokens with reuse detection, session/device management, and immediate revocation via Redis timestamps (`auth:revoked_before:*`, `auth:role_revoked_before:*`) + Kafka (`ppe.auth.revocation_event`).
- **Dynamic RBAC (59 Permissions):** Built-in core roles (`ADMIN`, `SAFETY_MANAGER`, `SAFETY_OFFICER`, `USER`) plus custom roles (such as a read-only `DEMO_VIEWER`), role hierarchy anti-escalation guards, and strict API-key permission scoping.
- **Account Security & OAuth:** TOTP 2FA with backup codes and 5-attempt lockout (`423`), Google OAuth with audience verification, Cloudflare Turnstile bot protection, password length caps (`max 128`), mandatory temporary password rotation, and Tombstone soft-delete with email/phone restoration.
- **Platform Administration:** System configs & feature flags (with secret redaction), Maintenance Mode (`FULL` / `READ_ONLY` with dynamic bypass policies), immutable Audit Logs (cross-service ingestion + bounded retention), and Redis-locked Scheduled Cron Jobs.

---

## Architecture (5-Layer Pattern)

Every domain module follows `Route -> Validation (Zod) -> Controller -> Service -> Repository`, with M2M `*InternalRouter` routes isolated behind `requireInternalServiceToken` and public `/api/v1` prefixes protected by `requireGatewayOrigin`.

---

## Local Setup & Commands

```bash
# 1. Install dependencies
pnpm install

# 2. Configure environment
cp .env.example .env

# 3. Generate RSA 2048-bit key pair (local dev only — never commit keys/)
openssl genrsa -out keys/private.key.pem 2048
openssl rsa -in keys/private.key.pem -pubout -out keys/public.key.pem

# 4. Generate Prisma client, migrate & seed (seed is blocked in production)
pnpm run prisma:generate
pnpm run db:migrate:deploy
pnpm run db:seed

# 5. Start development server (:9999)
pnpm dev
```

### Verification Commands

```bash
pnpm exec tsc --noEmit
pnpm run build
pnpm test
```

---

## Security Notes

- `keys/` and `*.pem` are excluded from Docker build contexts via `.dockerignore`.
- Never commit `.env` files or expose real secrets in logs or API responses.
- For complete system orchestration and ADRs, see [`smart-ppe-infra`](https://github.com/smart-ppe-monitoring/smart-ppe-infra).
