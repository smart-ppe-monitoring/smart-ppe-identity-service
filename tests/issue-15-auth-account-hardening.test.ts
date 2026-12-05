import { describe, it, before, after, afterEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { prisma } from "../src/database/prisma.client";
import { envConfig } from "../src/config/env.config";
import { mailConfig } from "../src/config/mail.config";
import { jwtConfig } from "../src/config/jwt.config";
import { r2Config } from "../src/config/r2.config";
import { AuthService } from "../src/modules/auth/auth.service";
import { AuthRepository } from "../src/modules/auth/auth.repository";
import {
  Auth2FAService,
  clearConsumedTempTokens,
} from "../src/modules/auth/services/auth-2fa.service";
import {
  loginSchema,
  registerSchema,
  forgotPasswordSchema,
  resendVerificationSchema,
} from "../src/modules/auth/auth.validation";
import authRouter from "../src/modules/auth/auth.route";
import { authRateLimitMiddleware } from "../src/middlewares/rate-limit.middleware";
import { maintenanceGuard } from "../src/middlewares/maintenance.middleware";
import { maintenanceCacheService } from "../src/common/services/maintenance-cache.service";
import { MailService } from "../src/common/services/mail.service";
import { encryptSecret } from "../src/common/helpers/crypto.helper";
import { generateTotpCode, generateTotpSecret } from "../src/common/helpers/totp.helper";
import { permissionCacheService } from "../src/common/services/permission-cache.service";
import { AppError } from "../src/common/errors/app-error";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { ROLES } from "../src/common/constants/role.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";

const USER_ID = "0199a001-0000-7000-8000-00000000a001";
const VICTIM_ID = "0199a001-0000-7000-8000-00000000b002";
const ROLE_ID = "0199a001-0000-7000-8000-00000000c003";
const R2_BASE = "https://cdn.smartppe.test";

const noopDispatcher: any = { notify: async () => {} };
const noopEventBus: any = { publish: async () => {}, relayPendingOutboxEvents: async () => 0 };

function makeR2(deleted: string[]) {
  return {
    deleteFile: async (key: string) => {
      deleted.push(key);
    },
    getPublicUrl: (key: string) => `${R2_BASE}/${key}`,
    getPublicBaseUrl: () => R2_BASE,
  } as any;
}

function isAppError(status: number, code?: string) {
  return (err: unknown) => {
    assert.ok(err instanceof AppError, String(err));
    assert.equal((err as AppError).statusCode, status);
    if (code) assert.equal((err as AppError).code, code);
    return true;
  };
}

describe("Issue #15: Public Auth, 2FA & self-service account hardening", () => {
  const originalBase = r2Config.publicBaseUrl;
  const originalFetch = globalThis.fetch;
  const originalClientId = envConfig.google.clientId;

  before(() => {
    (r2Config as any).publicBaseUrl = R2_BASE;
  });

  after(() => {
    (r2Config as any).publicBaseUrl = originalBase;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    (envConfig.google as any).clientId = originalClientId;
  });

  // ── Must Fix ──────────────────────────────────────────────────────────────
  it("MF-1: deactivation email link points to FE route /verify-email/deactivate", () => {
    assert.ok(
      mailConfig.deactivationUrl.endsWith("/verify-email/deactivate"),
      mailConfig.deactivationUrl,
    );
  });

  it("MF-3: maintenanceGuard exempts 2FA verify and Google login/url, still blocks other auth routes", async () => {
    const originalGetConfig = maintenanceCacheService.getConfig;
    (maintenanceCacheService as any).getConfig = async () => ({
      enabled: true,
      status: "MAINTENANCE",
      bypassIps: [],
      allowedRoles: [],
    });
    try {
      const guard = maintenanceGuard();
      const run = async (url: string) => {
        let nextArg: unknown = "not-called";
        const req: any = {
          originalUrl: url,
          url,
          path: url,
          headers: {},
          cookies: {},
          ip: "203.0.113.10",
          socket: { remoteAddress: "203.0.113.10" },
        };
        const res: any = {
          status() {
            return this;
          },
          json() {
            return this;
          },
          setHeader() {},
        };
        await guard(req, res, (arg?: unknown) => {
          nextArg = arg;
        });
        return nextArg;
      };

      for (const url of ["/api/v1/auth/2fa/verify", "/api/v1/auth/google", "/api/v1/auth/google/url?redirectUri=x"]) {
        assert.equal(await run(url), undefined, `${url} should pass through`);
      }
      const blocked = await run("/api/v1/auth/register");
      assert.notEqual(blocked, undefined, "register must stay blocked during maintenance");
    } finally {
      (maintenanceCacheService as any).getConfig = originalGetConfig;
    }
  });

  it("MF-6: confirmDeactivate tombstones email/phone, drops social links and deletes owned R2 avatar", async () => {
    let tombstoneArgs: any = null;
    const deleted: string[] = [];
    const repo: Partial<AuthRepository> = {
      findDeactivationToken: async () =>
        ({
          id: "tok-1",
          userId: USER_ID,
          expiresAt: new Date(Date.now() + 60_000),
          user: {
            id: USER_ID,
            email: "Self@Company.com",
            phoneNumber: "0901234567",
            avatarUrl: `${R2_BASE}/avatars/${USER_ID}/1700000000.webp`,
            isActive: true,
            deletedAt: null,
            roleId: ROLE_ID,
            role: { id: ROLE_ID, name: ROLES.USER },
          },
        }) as any,
      deactivateUserAndRevokeSessions: async (userId: string, tokenId: string, tombstone?: any) => {
        tombstoneArgs = { userId, tokenId, tombstone };
        return [] as any;
      },
      createAuditLog: async () => ({}) as any,
    };
    const service = new AuthService(repo as AuthRepository, undefined, makeR2(deleted), undefined, noopDispatcher, noopEventBus);

    await service.confirmDeactivate({ token: "raw-token" });

    assert.equal(tombstoneArgs.userId, USER_ID);
    assert.match(tombstoneArgs.tombstone.email, new RegExp(`^deleted_\\d+_${USER_ID}@tombstone\\.local$`));
    assert.equal(tombstoneArgs.tombstone.phoneNumber, null);
    assert.deepEqual(deleted, [`avatars/${USER_ID}/1700000000.webp`]);
  });

  it("MF-8: auth email schemas trim and lowercase", () => {
    const email = "  User@Company.COM ";
    assert.equal(loginSchema.parse({ email, password: "x" }).email, "user@company.com");
    assert.equal(
      registerSchema.parse({ email, password: "Abcdef1!" }).email,
      "user@company.com",
    );
    assert.equal(forgotPasswordSchema.parse({ email }).email, "user@company.com");
    assert.equal(resendVerificationSchema.parse({ email }).email, "user@company.com");
  });

  it("MF-10: updateProfile rejects traversal avatar URLs; confirmAvatarUpload never deletes poisoned old keys", async () => {
    const updates: any[] = [];
    const deleted: string[] = [];
    let currentAvatar = `${R2_BASE}/avatars/${USER_ID}/../${VICTIM_ID}/123.webp`;
    const repo: Partial<AuthRepository> = {
      findById: async () =>
        ({
          id: USER_ID,
          email: "a@b.c",
          avatarUrl: currentAvatar,
          isActive: true,
          role: { name: ROLES.USER },
        }) as any,
      updateProfile: async (_id: string, data: any) => {
        updates.push(data);
        return {} as any;
      },
    };
    const service = new AuthService(repo as AuthRepository, undefined, makeR2(deleted), undefined, noopDispatcher, noopEventBus);

    for (const bad of [
      `${R2_BASE}/avatars/${USER_ID}/../${VICTIM_ID}/123.webp`,
      `${R2_BASE}/avatars/${USER_ID}/%2e%2e/${VICTIM_ID}/123.webp`,
      `${R2_BASE}/avatars/${USER_ID}/..%2f${VICTIM_ID}/123.webp`,
      `${R2_BASE}/avatars/${VICTIM_ID}/123.webp`,
    ]) {
      await assert.rejects(
        () => service.updateProfile(USER_ID, { avatarUrl: bad }),
        isAppError(403, ERROR_CODE.FORBIDDEN),
        bad,
      );
    }
    assert.equal(updates.length, 0);

    // Poisoned previous avatar must not be deleted
    await service.confirmAvatarUpload(USER_ID, { key: `avatars/${USER_ID}/1700000001.webp` });
    assert.deepEqual(deleted, []);

    // Legit previous avatar is cleaned up
    currentAvatar = `${R2_BASE}/avatars/${USER_ID}/1700000001.webp`;
    await service.confirmAvatarUpload(USER_ID, { key: `avatars/${USER_ID}/1700000002.webp` });
    assert.deepEqual(deleted, [`avatars/${USER_ID}/1700000001.webp`]);
  });

  // ── Should Fix ────────────────────────────────────────────────────────────
  it("SF-2: self-deactivation anti-lockout only protects the ADMIN role and counts ROLES.ADMIN", async () => {
    const counted: Array<string | undefined> = [];
    const passwordHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";
    let tokensCreated = 0;
    const buildRepo = (roleName: string): Partial<AuthRepository> => ({
      findById: async () =>
        ({
          id: USER_ID,
          email: "mgr@company.com",
          password: passwordHash,
          isActive: true,
          roleId: ROLE_ID,
          role: { id: ROLE_ID, name: roleName },
        }) as any,
      countActiveAdmins: async (name?: string) => {
        counted.push(name);
        return 1;
      },
      createDeactivationToken: async () => {
        tokensCreated++;
        return {} as any;
      },
      createAuditLog: async () => ({}) as any,
    });

    const bcrypt = await import("bcryptjs");
    const realHash = await bcrypt.hash("Secret@123", 4);
    const withHash = (r: Partial<AuthRepository>) => ({
      ...r,
      findById: async () => ({ ...(await (r.findById as any)()), password: realHash }),
    });

    permissionCacheService.clear();
    (permissionCacheService as any).cache.set(ROLE_ID, {
      permissions: new Set<string>([PERMISSIONS.USER_ROLE_ASSIGN]),
      expiresAt: Date.now() + 600_000,
    });

    const customRoleService = new AuthService(
      withHash(buildRepo("SITE_DIRECTOR")) as AuthRepository,
      undefined,
      makeR2([]),
      undefined,
      noopDispatcher,
      noopEventBus,
    );
    await customRoleService.requestDeactivate(USER_ID, { password: "Secret@123" } as any);
    assert.equal(tokensCreated, 1, "custom role with USER_ROLE_ASSIGN must not be treated as last admin");

    const adminService = new AuthService(
      withHash(buildRepo(ROLES.ADMIN)) as AuthRepository,
      undefined,
      makeR2([]),
      undefined,
      noopDispatcher,
      noopEventBus,
    );
    await assert.rejects(
      () => adminService.requestDeactivate(USER_ID, { password: "Secret@123" } as any),
      isAppError(403, ERROR_CODE.FORBIDDEN),
    );
    assert.deepEqual(counted, [ROLES.ADMIN]);
    permissionCacheService.clear();
  });

  it("SF-4: clearing avatar stores null and deletes the owned R2 object", async () => {
    const updates: any[] = [];
    const deleted: string[] = [];
    const repo: Partial<AuthRepository> = {
      findById: async () =>
        ({
          id: USER_ID,
          avatarUrl: `${R2_BASE}/avatars/${USER_ID}/1700000003.webp`,
          isActive: true,
          role: { name: ROLES.USER },
        }) as any,
      updateProfile: async (_id: string, data: any) => {
        updates.push(data);
        return {} as any;
      },
    };
    const service = new AuthService(repo as AuthRepository, undefined, makeR2(deleted), undefined, noopDispatcher, noopEventBus);

    await service.updateProfile(USER_ID, { avatarUrl: "" });
    assert.equal(updates[0].avatarUrl, null);
    assert.deepEqual(deleted, [`avatars/${USER_ID}/1700000003.webp`]);
  });

  it("SF-5: PUT /auth/password is rate limited", () => {
    const layer = (authRouter as any).stack.find(
      (l: any) => l.route?.path === "/password" && l.route?.methods?.put,
    );
    assert.ok(layer, "PUT /password route must exist");
    const handlers = layer.route.stack.map((s: any) => s.handle);
    assert.ok(handlers.includes(authRateLimitMiddleware));
  });

  it("SF-7: admin-locked accounts cannot request or complete password reset", async () => {
    let tokensCreated = 0;
    let passwordReset = 0;
    const locked = {
      id: USER_ID,
      email: "locked@company.com",
      isActive: false,
      emailVerifiedAt: new Date("2026-01-01T00:00:00Z"),
      deletedAt: null,
    };
    const repo: Partial<AuthRepository> = {
      findByEmail: async () => locked as any,
      createPasswordResetToken: async () => {
        tokensCreated++;
        return {} as any;
      },
      findPasswordResetToken: async () =>
        ({ id: "prt-1", userId: USER_ID, expiresAt: new Date(Date.now() + 60_000), user: locked }) as any,
      deletePasswordResetToken: async () => ({}) as any,
      resetPasswordAndRevokeTokens: async () => {
        passwordReset++;
        return [] as any;
      },
    };
    const service = new AuthService(repo as AuthRepository, undefined, makeR2([]), undefined, noopDispatcher, noopEventBus);

    await service.forgotPassword({ email: "locked@company.com" } as any);
    assert.equal(tokensCreated, 0);
    await assert.rejects(
      () => service.resetPassword({ token: "t", newPassword: "NewPass@123" } as any),
      isAppError(403, ERROR_CODE.USER_INACTIVE),
    );
    assert.equal(passwordReset, 0);
  });

  it("SF-7: googleLogin enforces lockedUntil, resets failed attempts and refuses double-linking another Google account", async () => {
    (envConfig.google as any).clientId = "test-google-client.apps.googleusercontent.com";
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify({
          iss: "https://accounts.google.com",
          sub: "google-sub-NEW",
          aud: envConfig.google.clientId,
          email: "linked@company.com",
          email_verified: true,
          name: "Linked",
          exp: String(Math.floor(Date.now() / 1000) + 3600),
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      )) as any;

    const baseUser: any = {
      id: USER_ID,
      email: "linked@company.com",
      isActive: true,
      emailVerifiedAt: new Date(),
      deletedAt: null,
      twoFactorEnabled: false,
      mustChangePassword: false,
      failedLoginAttempts: 3,
      lockedUntil: null,
      siteIds: [],
      roleId: ROLE_ID,
      role: { id: ROLE_ID, name: ROLES.USER },
    };
    permissionCacheService.clear();
    (permissionCacheService as any).cache.set(ROLE_ID, {
      permissions: new Set<string>(),
      expiresAt: Date.now() + 600_000,
    });

    // 1. Locked account (linked via social) -> 423
    const lockedRepo: Partial<AuthRepository> = {
      findBySocial: async () => ({ ...baseUser, lockedUntil: new Date(Date.now() + 600_000) }),
    };
    await assert.rejects(
      () =>
        new AuthService(lockedRepo as AuthRepository, undefined, makeR2([]), undefined, noopDispatcher, noopEventBus).googleLogin({
          idToken: "id-token",
        }),
      isAppError(423, ERROR_CODE.ACCOUNT_LOCKED),
    );

    // 2. Existing local account already linked to a different Google account -> 409, no new link
    let linkCalls = 0;
    const doubleLinkRepo: Partial<AuthRepository> = {
      findBySocial: async () => null,
      findByEmail: async () => ({ ...baseUser }),
      findUserSocialByProvider: async () => ({ id: "s-1", providerUserId: "google-sub-OLD" }) as any,
      linkSocialAccount: async () => {
        linkCalls++;
        return {} as any;
      },
    };
    await assert.rejects(
      () =>
        new AuthService(doubleLinkRepo as AuthRepository, undefined, makeR2([]), undefined, noopDispatcher, noopEventBus).googleLogin({
          idToken: "id-token",
        }),
      isAppError(409, ERROR_CODE.DUPLICATE_ENTRY),
    );
    assert.equal(linkCalls, 0);

    // 3. Successful login resets failed attempts
    const lockoutUpdates: any[] = [];
    const okRepo: Partial<AuthRepository> = {
      findBySocial: async () => ({ ...baseUser }),
      updateLockout: async (_id: string, data: any) => {
        lockoutUpdates.push(data);
        return {} as any;
      },
      saveRefreshToken: async () => ({}) as any,
      createAuditLog: async () => ({}) as any,
    };
    const res = await new AuthService(okRepo as AuthRepository, undefined, makeR2([]), undefined, noopDispatcher, noopEventBus).googleLogin({
      idToken: "id-token",
    });
    assert.ok("accessToken" in res);
    assert.deepEqual(lockoutUpdates, [{ failedLoginAttempts: 0, lockedUntil: null }]);
    permissionCacheService.clear();
  });

  it("SF-8: TOTP code cannot be replayed within its window and fallback refresh token uses REFRESH purpose", async () => {
    clearConsumedTempTokens();
    const secret = generateTotpSecret(20);
    const user: any = {
      id: USER_ID,
      email: "totp@company.com",
      isActive: true,
      twoFactorEnabled: true,
      twoFactorSecret: encryptSecret(secret),
      twoFactorBackupCodes: [],
      failedLoginAttempts: 0,
      lockedUntil: null,
      siteIds: [],
      roleId: ROLE_ID,
      role: { id: ROLE_ID, name: "ADMIN" },
    };
    const repo: any = {
      findById: async () => user,
      saveRefreshToken: async () => ({}),
      createAuditLog: async () => ({}),
    };
    const svc = new Auth2FAService(() => repo as AuthRepository);
    const mintTemp = () =>
      jwt.sign(
        { id: USER_ID, purpose: "2FA_VERIFICATION", jti: crypto.randomUUID() },
        jwtConfig.tempSecret,
        { expiresIn: "5m" },
      );
    const code = generateTotpCode(secret);

    const first = await svc.verify2FALogin({ tempToken: mintTemp(), code } as any);
    const decoded = jwt.decode(first.refreshToken) as any;
    assert.equal(decoded.purpose, JWT_PURPOSE.REFRESH);

    await assert.rejects(
      () => svc.verify2FALogin({ tempToken: mintTemp(), code } as any),
      isAppError(400, ERROR_CODE.TWO_FACTOR_INVALID_CODE),
    );
    clearConsumedTempTokens();
  });

  it("Prod: Resend fallback sender uses Smart PPE branding instead of App Template", async () => {
    const originalKey = process.env.RESEND_API_KEY;
    const originalFrom = mailConfig.from;
    process.env.RESEND_API_KEY = "re_test_key";
    (mailConfig as any).from = "smartppe.alerts@gmail.com";
    let sentFrom = "";
    globalThis.fetch = (async (_url: any, init: any) => {
      sentFrom = JSON.parse(init.body).from;
      return new Response("{}", { status: 200 });
    }) as any;
    try {
      const mail = new MailService();
      await (mail as any).sendViaResend({ to: "x@y.z", subject: "s", html: "<p>h</p>" });
      assert.equal(sentFrom, "Smart PPE Monitoring <onboarding@resend.dev>");
    } finally {
      (mailConfig as any).from = originalFrom;
      if (originalKey === undefined) delete process.env.RESEND_API_KEY;
      else process.env.RESEND_API_KEY = originalKey;
    }
  });

  // ── Live PostgreSQL repository checks ─────────────────────────────────────
  describe("Live DB: case-insensitive email lookup and tombstoned self-deactivation", () => {
    let dbAvailable = false;
    let roleId = "";
    const createdUserIds: string[] = [];
    const suffix = crypto.randomUUID().slice(0, 8);

    before(async () => {
      try {
        await prisma.$queryRaw`SELECT 1`;
        dbAvailable = true;
        const role = await prisma.role.findFirst({ where: { name: ROLES.USER } });
        if (!role) dbAvailable = false;
        else roleId = role.id;
      } catch {
        dbAvailable = false;
      }
    });

    after(async () => {
      if (createdUserIds.length > 0) {
        await prisma.userSocial.deleteMany({ where: { userId: { in: createdUserIds } } }).catch(() => {});
        await prisma.verificationToken.deleteMany({ where: { userId: { in: createdUserIds } } }).catch(() => {});
        await prisma.refreshToken.deleteMany({ where: { userId: { in: createdUserIds } } }).catch(() => {});
        await prisma.user.deleteMany({ where: { id: { in: createdUserIds } } }).catch(() => {});
      }
      await prisma.$disconnect().catch(() => {});
    });

    it("findByEmail matches regardless of stored casing", async (t) => {
      if (!dbAvailable) return t.skip("PostgreSQL unavailable");
      const user = await prisma.user.create({
        data: { email: `Mixed.Case-${suffix}@SmartPPE.Local`, roleId, isActive: true, siteIds: [] },
      });
      createdUserIds.push(user.id);
      const found = await new AuthRepository().findByEmail(`mixed.case-${suffix}@smartppe.local`);
      assert.equal(found?.id, user.id);
    });

    it("deactivateUserAndRevokeSessions frees email/phone and removes social links", async (t) => {
      if (!dbAvailable) return t.skip("PostgreSQL unavailable");
      const phone = `09${String(Date.now()).slice(-8)}`;
      const email = `self-deact-${suffix}@smartppe.local`;
      const user = await prisma.user.create({
        data: { email, phoneNumber: phone, roleId, isActive: true, siteIds: [] },
      });
      createdUserIds.push(user.id);
      await prisma.userSocial.create({
        data: { userId: user.id, provider: "GOOGLE", providerUserId: `g-${suffix}` },
      });
      const token = await prisma.verificationToken.create({
        data: {
          userId: user.id,
          token: `deact-${suffix}`,
          type: "DEACTIVATION",
          expiresAt: new Date(Date.now() + 60_000),
        },
      });

      const tombstoneEmail = `deleted_${Date.now()}_${user.id}@tombstone.local`;
      await new AuthRepository().deactivateUserAndRevokeSessions(user.id, token.id, {
        email: tombstoneEmail,
        phoneNumber: null,
      });

      const after = await prisma.user.findUnique({ where: { id: user.id } });
      assert.equal(after?.email, tombstoneEmail);
      assert.equal(after?.phoneNumber, null);
      assert.ok(after?.deletedAt);
      assert.equal(await prisma.userSocial.count({ where: { userId: user.id } }), 0);

      // Same email + phone can register again without P2002
      const again = await prisma.user.create({
        data: { email, phoneNumber: phone, roleId, isActive: false, siteIds: [] },
      });
      createdUserIds.push(again.id);
    });
  });
});
