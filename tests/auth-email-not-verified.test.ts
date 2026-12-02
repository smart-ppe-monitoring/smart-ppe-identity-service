import { describe, it, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import type http from "node:http";
import type { AddressInfo } from "node:net";
import bcrypt from "bcryptjs";
import app from "../src/identity.app";
import { prisma } from "../src/database/prisma.client";
import { envConfig } from "../src/config/env.config";
import { AuthService } from "../src/modules/auth/auth.service";
import { AuthRepository } from "../src/modules/auth/auth.repository";
import { UserService } from "../src/modules/users/user.service";
import { UserRepository } from "../src/modules/users/user.repository";
import { ERROR_CODE as SHARED_ERROR_CODE } from "../../smart-ppe-shared-contracts/src/errors/error-code";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { AppError } from "../src/common/errors/app-error";
import { ROLES } from "../src/common/constants/role.constant";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";
import { VERIFICATION_TOKEN_TYPE } from "../src/common/constants/verification-token.constant";
import { permissionCacheService } from "../src/common/services/permission-cache.service";
import { turnstileService } from "../src/common/services/turnstile.service";
import { EventBusService } from "../src/common/services/event-bus.service";
import { swaggerSpec } from "../src/config/swagger.config";

describe("EMAIL_NOT_VERIFIED vs USER_INACTIVE Login Separation", () => {
  const originalFetch = globalThis.fetch;
  const originalGoogleClientId = envConfig.google.clientId;
  const roleId = "a0000000-0000-0000-0000-000000000001";

  afterEach(() => {
    globalThis.fetch = originalFetch;
    (envConfig.google as any).clientId = originalGoogleClientId;
  });

  describe("1. Error Codes & OpenAPI Contract", () => {
    it("should define EMAIL_NOT_VERIFIED identically in shared-contracts and identity-service", () => {
      assert.strictEqual(ERROR_CODE.EMAIL_NOT_VERIFIED, "EMAIL_NOT_VERIFIED");
      assert.strictEqual(
        SHARED_ERROR_CODE.EMAIL_NOT_VERIFIED,
        ERROR_CODE.EMAIL_NOT_VERIFIED,
      );
      assert.notStrictEqual(
        ERROR_CODE.EMAIL_NOT_VERIFIED,
        ERROR_CODE.USER_INACTIVE,
      );
    });

    it("OpenAPI spec should document 403 EMAIL_NOT_VERIFIED and USER_INACTIVE on POST /auth/login", () => {
      const loginSpec = (swaggerSpec as any).paths?.["/auth/login"]?.post;
      assert.ok(loginSpec?.responses?.["403"]);
      const desc = String(loginSpec.responses["403"].description || "");
      assert.ok(desc.includes("EMAIL_NOT_VERIFIED"));
      assert.ok(desc.includes("USER_INACTIVE"));
    });
  });

  describe("2. AuthService.login Unit Tests", () => {
    let passwordHash: string;

    before(async () => {
      passwordHash = await bcrypt.hash("ValidPass@123", 10);
    });

    function buildLoginService(user: any) {
      const mockRepo: Partial<AuthRepository> = {
        findByEmail: async () => user,
        updateLockout: async () => user,
      };
      return new AuthService(mockRepo as AuthRepository);
    }

    it("returns 403 EMAIL_NOT_VERIFIED when unverified user (emailVerifiedAt: null) logs in with valid password", async () => {
      const svc = buildLoginService({
        id: "user-unverified-1",
        email: "unverified@smartppe.local",
        password: passwordHash,
        isActive: false,
        emailVerifiedAt: null,
        failedLoginAttempts: 0,
        lockedUntil: null,
        deletedAt: null,
        roleId,
        role: { id: roleId, name: ROLES.USER },
      });

      await assert.rejects(
        () =>
          svc.login({
            email: "unverified@smartppe.local",
            password: "ValidPass@123",
          }),
        (err: unknown) => {
          assert.ok(err instanceof AppError);
          assert.strictEqual(err.statusCode, 403);
          assert.strictEqual(err.code, ERROR_CODE.EMAIL_NOT_VERIFIED);
          assert.match(err.message, /xác minh/i);
          return true;
        },
      );
    });

    it("returns 403 USER_INACTIVE when admin-disabled user (emailVerifiedAt != null) logs in with valid password", async () => {
      const svc = buildLoginService({
        id: "user-disabled-1",
        email: "disabled@smartppe.local",
        password: passwordHash,
        isActive: false,
        emailVerifiedAt: new Date("2026-11-01T00:00:00.000Z"),
        failedLoginAttempts: 0,
        lockedUntil: null,
        deletedAt: null,
        roleId,
        role: { id: roleId, name: ROLES.USER },
      });

      await assert.rejects(
        () =>
          svc.login({
            email: "disabled@smartppe.local",
            password: "ValidPass@123",
          }),
        (err: unknown) => {
          assert.ok(err instanceof AppError);
          assert.strictEqual(err.statusCode, 403);
          assert.strictEqual(err.code, ERROR_CODE.USER_INACTIVE);
          assert.match(err.message, /vô hiệu hóa/i);
          return true;
        },
      );
    });

    it("preserves backward compatibility returning 403 USER_INACTIVE when emailVerifiedAt is undefined", async () => {
      const svc = buildLoginService({
        id: "user-legacy-mock-1",
        email: "legacy@smartppe.local",
        password: passwordHash,
        isActive: false,
        failedLoginAttempts: 0,
        lockedUntil: null,
        deletedAt: null,
        roleId,
        role: { id: roleId, name: ROLES.USER },
      });

      await assert.rejects(
        () =>
          svc.login({
            email: "legacy@smartppe.local",
            password: "ValidPass@123",
          }),
        (err: unknown) => {
          assert.ok(err instanceof AppError);
          assert.strictEqual(err.statusCode, 403);
          assert.strictEqual(err.code, ERROR_CODE.USER_INACTIVE);
          return true;
        },
      );
    });

    it("SEC-05: returns 401 INVALID_CREDENTIALS instead of EMAIL_NOT_VERIFIED when unverified user submits wrong password", async () => {
      const svc = buildLoginService({
        id: "user-unverified-2",
        email: "unverified2@smartppe.local",
        password: passwordHash,
        isActive: false,
        emailVerifiedAt: null,
        failedLoginAttempts: 0,
        lockedUntil: null,
        deletedAt: null,
        roleId,
        role: { id: roleId, name: ROLES.USER },
      });

      await assert.rejects(
        () =>
          svc.login({
            email: "unverified2@smartppe.local",
            password: "WrongPassword@999",
          }),
        (err: unknown) => {
          assert.ok(err instanceof AppError);
          assert.strictEqual(err.statusCode, 401);
          assert.strictEqual(err.code, ERROR_CODE.INVALID_CREDENTIALS);
          return true;
        },
      );
    });
  });

  describe("3. AuthService.resendVerification & verifyEmail Security Hardening", () => {
    it("resendVerification creates verification token and publishes outbox event for unverified user (emailVerifiedAt: null)", async () => {
      let createdTokenPayload: any = null;
      let publishedEvent: any = null;

      const mockRepo: Partial<AuthRepository> = {
        findByEmail: async () =>
          ({
            id: "unverified-resend-1",
            email: "pending@smartppe.local",
            isActive: false,
            emailVerifiedAt: null,
            deletedAt: null,
          }) as any,
        findActiveVerificationTokenByUserId: async () => null,
        createVerificationToken: async (
          userId,
          token,
          expiresAt,
          afterCreate,
        ) => {
          createdTokenPayload = { userId, token, expiresAt };
          if (afterCreate) {
            await afterCreate({} as any);
          }
          return {} as any;
        },
      };

      const svc = new AuthService(mockRepo as AuthRepository);
      (svc as any).eventBus = {
        publish: async (eventName: string, payload: unknown) => {
          publishedEvent = { eventName, payload };
        },
        relayPendingOutboxEvents: async () => {},
      };

      await svc.resendVerification({ email: "pending@smartppe.local" });

      assert.ok(createdTokenPayload);
      assert.strictEqual(createdTokenPayload.userId, "unverified-resend-1");
      assert.ok(publishedEvent);
      assert.strictEqual(publishedEvent.payload.userId, "unverified-resend-1");
    });

    it("resendVerification silently no-ops for admin-disabled user (isActive: false, emailVerifiedAt != null)", async () => {
      let createCalled = false;
      const mockRepo: Partial<AuthRepository> = {
        findByEmail: async () =>
          ({
            id: "disabled-resend-1",
            email: "disabled@smartppe.local",
            isActive: false,
            emailVerifiedAt: new Date("2026-10-01T00:00:00.000Z"),
            deletedAt: null,
          }) as any,
        findActiveVerificationTokenByUserId: async () => {
          throw new Error("Should not check tokens for verified/disabled user");
        },
        createVerificationToken: async () => {
          createCalled = true;
          return {} as any;
        },
      };

      const svc = new AuthService(mockRepo as AuthRepository);
      await svc.resendVerification({ email: "disabled@smartppe.local" });
      assert.strictEqual(createCalled, false);
    });

    it("verifyEmail activates unverified user and sets active state", async () => {
      let activatedUserId = "";
      let activatedTokenId = "";

      const mockRepo: Partial<AuthRepository> = {
        findVerificationToken: async () =>
          ({
            id: "tok-unverified-1",
            userId: "user-unverified-3",
            expiresAt: new Date(Date.now() + 3600_000),
            user: {
              id: "user-unverified-3",
              isActive: false,
              emailVerifiedAt: null,
              deletedAt: null,
            },
          }) as any,
        activateUserAndDeleteToken: async (userId, tokenId) => {
          activatedUserId = userId;
          activatedTokenId = tokenId;
          return [] as any;
        },
      };

      const svc = new AuthService(mockRepo as AuthRepository);
      await svc.verifyEmail("valid-token");

      assert.strictEqual(activatedUserId, "user-unverified-3");
      assert.strictEqual(activatedTokenId, "tok-unverified-1");
    });

    it("verifyEmail deletes token and throws 403 USER_INACTIVE when user was previously verified and admin-disabled", async () => {
      let deletedTokenId = "";
      let activateCalled = false;

      const mockRepo: Partial<AuthRepository> = {
        findVerificationToken: async () =>
          ({
            id: "tok-disabled-1",
            userId: "user-disabled-2",
            expiresAt: new Date(Date.now() + 3600_000),
            user: {
              id: "user-disabled-2",
              isActive: false,
              emailVerifiedAt: new Date("2026-10-01T00:00:00.000Z"),
              deletedAt: null,
            },
          }) as any,
        deleteVerificationToken: async (tokenId) => {
          deletedTokenId = tokenId;
          return {} as any;
        },
        activateUserAndDeleteToken: async () => {
          activateCalled = true;
          return [] as any;
        },
      };

      const svc = new AuthService(mockRepo as AuthRepository);
      await assert.rejects(
        () => svc.verifyEmail("token-for-disabled"),
        (err: unknown) => {
          assert.ok(err instanceof AppError);
          assert.strictEqual(err.statusCode, 403);
          assert.strictEqual(err.code, ERROR_CODE.USER_INACTIVE);
          return true;
        },
      );

      assert.strictEqual(deletedTokenId, "tok-disabled-1");
      assert.strictEqual(activateCalled, false);
    });
  });

  describe("4. AuthService.googleLogin with emailVerifiedAt", () => {
    beforeEach(() => {
      (envConfig.google as any).clientId =
        "test-google-client-id.apps.googleusercontent.com";
      permissionCacheService.clear();
      (permissionCacheService as any).cache.set(roleId, {
        permissions: new Set<string>(),
        expiresAt: Date.now() + 600_000,
      });
    });

    function mockGoogleTokenInfo(email: string, sub: string) {
      globalThis.fetch = async () =>
        new Response(
          JSON.stringify({
            iss: "https://accounts.google.com",
            sub,
            aud: envConfig.google.clientId,
            email,
            email_verified: true,
            name: "Google Tester",
            exp: String(Math.floor(Date.now() / 1000) + 3600),
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
    }

    it("blocks admin-disabled unlinked user (emailVerifiedAt != null) even if an active token existed", async () => {
      mockGoogleTokenInfo("disabled@smartppe.local", "sub-disabled");
      let linkedCalled = false;

      const mockRepo: Partial<AuthRepository> = {
        findBySocial: async () => null,
        findByEmail: async () =>
          ({
            id: "admin-disabled-google-1",
            email: "disabled@smartppe.local",
            isActive: false,
            emailVerifiedAt: new Date("2026-10-01T00:00:00.000Z"),
            deletedAt: null,
            roleId,
            role: { id: roleId, name: ROLES.USER },
          }) as any,
        findActiveVerificationTokenByUserId: async () =>
          ({ id: "stray-token" }) as any,
        linkAndActivateSocialUser: async () => {
          linkedCalled = true;
          return {} as any;
        },
      };

      const svc = new AuthService(mockRepo as AuthRepository);
      await assert.rejects(
        () => svc.googleLogin({ idToken: "valid-id-token" }),
        (err: unknown) =>
          err instanceof AppError &&
          err.statusCode === 403 &&
          err.code === ERROR_CODE.USER_INACTIVE,
      );
      assert.strictEqual(linkedCalled, false);
    });

    it("blocks linking/activating unverified local user (emailVerifiedAt: null) when verification token is missing or expired, and activates when active token exists", async () => {
      mockGoogleTokenInfo("expired-unverified@smartppe.local", "sub-unverified");
      let linkClearedPassword = false;

      const localUser: any = {
        id: "unverified-local-google-1",
        email: "expired-unverified@smartppe.local",
        fullName: "Pending User",
        password: "hashed-password",
        isActive: false,
        emailVerifiedAt: null,
        deletedAt: null,
        twoFactorEnabled: false,
        mustChangePassword: false,
        siteIds: [],
        roleId,
        role: { id: roleId, name: ROLES.USER },
      };

      const mockRepoMissingToken: Partial<AuthRepository> = {
        findBySocial: async () => null,
        findByEmail: async () => ({ ...localUser }),
        findActiveVerificationTokenByUserId: async () => null,
        linkAndActivateSocialUser: async () => ({ ...localUser, isActive: true }),
      };

      const svcMissing = new AuthService(mockRepoMissingToken as AuthRepository);
      await assert.rejects(
        () => svcMissing.googleLogin({ idToken: "valid-id-token" }),
        (err: unknown) =>
          err instanceof AppError &&
          err.statusCode === 403 &&
          err.code === ERROR_CODE.USER_INACTIVE,
      );

      const mockRepoValidToken: Partial<AuthRepository> = {
        findBySocial: async () => null,
        findByEmail: async () => ({ ...localUser }),
        findActiveVerificationTokenByUserId: async () =>
          ({ id: "active-verify-tok-1" }) as any,
        linkAndActivateSocialUser: async (_uid, _p, _sub, options) => {
          linkClearedPassword = Boolean(options?.clearPassword);
          return {
            ...localUser,
            isActive: true,
            emailVerifiedAt: new Date(),
            password: null,
          };
        },
        saveRefreshToken: async () => ({}) as any,
        findUserDevice: async () => ({ id: "dev-1" }) as any,
        updateUserDeviceLastLogin: async () => ({}) as any,
        createAuditLog: async () => ({}) as any,
      };

      const svc = new AuthService(mockRepoValidToken as AuthRepository);
      const res = await svc.googleLogin({ idToken: "valid-id-token" });

      assert.strictEqual(linkClearedPassword, true);
      assert.ok("accessToken" in res);
      assert.strictEqual(res.user.email, "expired-unverified@smartppe.local");
    });
  });

  describe("5. UserService.create & UserService.update Unit Tests", () => {
    it("UserService.create passes emailVerifiedAt alongside isActive: true", async () => {
      let createArg: any = null;

      const mockUserRepo: Partial<UserRepository> = {
        findByEmail: async () => null,
        findRoleById: async () => ({ id: roleId, name: ROLES.USER }) as any,
        create: async (data) => {
          createArg = data;
          return { id: "new-user-1", ...data } as any;
        },
      };

      const userService = new UserService(mockUserRepo as UserRepository);
      await userService.create({
        email: "created-by-admin@smartppe.local",
        password: "UserPass@123",
        fullName: "Admin Created",
        roleId,
      });

      assert.strictEqual(createArg.isActive, true);
      assert.ok(createArg.emailVerifiedAt instanceof Date);
    });

    it("UserService.update preserves emailVerifiedAt on deactivate and backfills it on activate if null", async () => {
      const targetUserId = "01900000-0000-7000-8000-000000000099";
      const updatePayloads: Array<any> = [];
      let currentUser: any = {
        id: targetUserId,
        email: "target@smartppe.local",
        isActive: false,
        emailVerifiedAt: null,
        deletedAt: null,
        roleId,
        role: { id: roleId, name: ROLES.USER },
      };

      const mockUserRepo: Partial<UserRepository> = {
        findById: async () => currentUser,
        update: async (_id, data) => {
          updatePayloads.push(data);
          currentUser = { ...currentUser, ...data };
          return currentUser;
        },
      };

      const userService = new UserService(mockUserRepo as UserRepository);

      // Activate previously unverified user -> backfills emailVerifiedAt
      await userService.update(targetUserId, { isActive: true });
      assert.strictEqual(updatePayloads[0].isActive, true);
      assert.ok(updatePayloads[0].emailVerifiedAt instanceof Date);

      // Deactivate verified user -> does NOT clear emailVerifiedAt
      await userService.update(targetUserId, { isActive: false });
      assert.strictEqual(updatePayloads[1].isActive, false);
      assert.strictEqual("emailVerifiedAt" in updatePayloads[1], false);
    });
  });

  describe("6. Live HTTP + PostgreSQL (ppe_identity_db) E2E Tests", () => {
    let dbAvailable = false;
    let server: http.Server | null = null;
    let baseUrl = "";
    let userRoleId = "";
    let prevNodeEnv: string | undefined;
    const createdUserIds: string[] = [];
    const suffix = crypto.randomBytes(4).toString("hex");
    const originalVerifyToken = turnstileService.verifyToken.bind(turnstileService);

    async function requestAuth(
      method: "POST",
      path: string,
      body: unknown,
    ) {
      const headers: Record<string, string> = {
        "content-type": "application/json",
      };
      if (envConfig.gateway.internalSecret) {
        headers[GATEWAY_HEADERS.INTERNAL_SECRET] =
          envConfig.gateway.internalSecret;
      }
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers,
        body: JSON.stringify(body),
      });
      const text = await res.text();
      return {
        status: res.status,
        body: text ? JSON.parse(text) : null,
      };
    }

    before(async () => {
      try {
        await prisma.$queryRaw`SELECT 1`;
        dbAvailable = true;
      } catch {
        dbAvailable = false;
        return;
      }

      permissionCacheService.clear();
      let userRole = await prisma.role.findFirst({
        where: { name: ROLES.USER },
      });
      if (!userRole) {
        userRole = await prisma.role.create({
          data: {
            name: ROLES.USER,
            description: "Temporary test role for EMAIL_NOT_VERIFIED E2E",
            isSystem: true,
          },
        });
      }
      userRoleId = userRole.id;

      server = await new Promise<http.Server>((resolve) => {
        const s = app.listen(0, "127.0.0.1", () => resolve(s));
      });
      const addr = server.address() as AddressInfo;
      baseUrl = `http://127.0.0.1:${addr.port}`;
      prevNodeEnv = process.env.NODE_ENV;
      process.env.NODE_ENV = "test";
      turnstileService.verifyToken = async () => ({ isValid: true });
    });

    after(async () => {
      process.env.NODE_ENV = prevNodeEnv;
      turnstileService.verifyToken = originalVerifyToken;
      if (server) {
        server.closeAllConnections?.();
        await new Promise<void>((resolve) => server!.close(() => resolve()));
      }
      if (dbAvailable && createdUserIds.length > 0) {
        await prisma.outboxEvent
          .deleteMany({ where: { aggregateId: { in: createdUserIds } } })
          .catch(() => {});
        await prisma.verificationToken
          .deleteMany({ where: { userId: { in: createdUserIds } } })
          .catch(() => {});
        await prisma.refreshToken
          .deleteMany({ where: { userId: { in: createdUserIds } } })
          .catch(() => {});
        await prisma.userDevice
          .deleteMany({ where: { userId: { in: createdUserIds } } })
          .catch(() => {});
        await prisma.user
          .deleteMany({ where: { id: { in: createdUserIds } } })
          .catch(() => {});
      }
    });

    it("distinguishes EMAIL_NOT_VERIFIED (even after token cleanup) from USER_INACTIVE after admin disable and blocks resend for disabled accounts", async (t) => {
      if (!dbAvailable) {
        t.skip("PostgreSQL ppe_identity_db is unavailable");
        return;
      }

      const email = `e2e-email-status-${suffix}@smartppe.local`;
      const password = "E2eUserPass@123";
      const created = await prisma.user.create({
        data: {
          email,
          password: await bcrypt.hash(password, 10),
          fullName: "E2E Verification Status User",
          roleId: userRoleId,
          isActive: false,
          emailVerifiedAt: null,
          siteIds: [],
        },
      });
      createdUserIds.push(created.id);

      // 1. SEC-05: Wrong password on unverified account returns 401 INVALID_CREDENTIALS
      const wrongPassRes = await requestAuth("POST", "/api/v1/auth/login", {
        email,
        password: "WrongPass@999",
      });
      assert.strictEqual(wrongPassRes.status, 401);
      assert.strictEqual(wrongPassRes.body.code, ERROR_CODE.INVALID_CREDENTIALS);

      // 2. Correct password on unverified account (no tokens at all) still returns 403 EMAIL_NOT_VERIFIED
      const unverifiedRes = await requestAuth("POST", "/api/v1/auth/login", {
        email,
        password,
      });
      assert.strictEqual(unverifiedRes.status, 403);
      assert.strictEqual(unverifiedRes.body.code, ERROR_CODE.EMAIL_NOT_VERIFIED);

      // 3. Resend verification creates a verification token + outbox event for unverified user
      const resendRes1 = await requestAuth(
        "POST",
        "/api/v1/auth/resend-verification",
        { email },
      );
      assert.strictEqual(resendRes1.status, 200);

      const outbox = await prisma.outboxEvent.findFirst({
        where: { aggregateId: created.id },
        orderBy: { createdAt: "desc" },
      });
      assert.ok(outbox, "Outbox event with verification token should exist");
      const decryptedPayload =
        EventBusService.prototype.decryptSensitivePayloadFields(
          outbox.payload as Record<string, any>,
        );
      const plainToken = decryptedPayload?.verifyToken;
      assert.ok(
        plainToken,
        "Decrypted verifyToken should be present in outbox payload",
      );

      // 4. Verify email activates user and populates emailVerifiedAt
      const verifyRes = await requestAuth("POST", "/api/v1/auth/verify-email", {
        token: plainToken,
      });
      assert.strictEqual(verifyRes.status, 200);

      const verifiedUser = await prisma.user.findUnique({
        where: { id: created.id },
      });
      assert.strictEqual(verifiedUser?.isActive, true);
      assert.ok(verifiedUser?.emailVerifiedAt instanceof Date);

      // 5. Simulate Admin disabling the verified account
      await prisma.user.update({
        where: { id: created.id },
        data: { isActive: false },
      });

      // 6. Login now returns 403 USER_INACTIVE
      const disabledRes = await requestAuth("POST", "/api/v1/auth/login", {
        email,
        password,
      });
      assert.strictEqual(disabledRes.status, 403);
      assert.strictEqual(disabledRes.body.code, ERROR_CODE.USER_INACTIVE);

      // 7. Resend verification on admin-disabled user does NOT create any verification token
      const tokenCountBefore = await prisma.verificationToken.count({
        where: { userId: created.id, type: VERIFICATION_TOKEN_TYPE.EMAIL_VERIFICATION },
      });
      assert.strictEqual(tokenCountBefore, 0);

      const resendRes2 = await requestAuth(
        "POST",
        "/api/v1/auth/resend-verification",
        { email },
      );
      assert.strictEqual(resendRes2.status, 200);

      const tokenCountAfter = await prisma.verificationToken.count({
        where: { userId: created.id, type: VERIFICATION_TOKEN_TYPE.EMAIL_VERIFICATION },
      });
      assert.strictEqual(tokenCountAfter, 0);
    });
  });
});
