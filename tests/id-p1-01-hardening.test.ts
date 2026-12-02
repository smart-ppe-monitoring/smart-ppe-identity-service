import { describe, it, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { AuthService } from "../src/modules/auth/auth.service";
import { AuthRepository } from "../src/modules/auth/auth.repository";
import {
  Auth2FAService,
  clearConsumedTempTokens,
} from "../src/modules/auth/services/auth-2fa.service";
import { UserService } from "../src/modules/users/user.service";
import { R2Service } from "../src/common/services/r2.service";
import { CronService } from "../src/modules/cron/cron.service";
import { notificationDispatcher } from "../src/common/services/notification-dispatcher.service";
import { systemConfigService } from "../src/modules/system-config/system-config.service";
import { eventBus } from "../src/common/services/event-bus.service";
import { hashToken, encryptSecret } from "../src/common/helpers/crypto.helper";
import { generateTotpCode } from "../src/common/helpers/totp.helper";
import { prisma } from "../src/database/prisma.client";
import { jwtConfig } from "../src/config/jwt.config";
import { r2Config } from "../src/config/r2.config";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { AppError } from "../src/common/errors/app-error";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { EVENT_NAMES } from "../src/common/constants/event.constant";
import { CRON_JOB_STATUS } from "../src/common/constants/cron.constant";
import { NOTIFICATION_CHANNEL } from "../src/common/constants/notification.constant";

describe("ID-P1-01: Identity concurrency, BOLA, digest & MinIO fallback hardening", () => {
  const createdUserIds: string[] = [];

  after(async () => {
    try {
      if (createdUserIds.length > 0) {
        await prisma.refreshToken
          .deleteMany({ where: { userId: { in: createdUserIds } } })
          .catch(() => {});
        await prisma.user
          .deleteMany({ where: { id: { in: createdUserIds } } })
          .catch(() => {});
      }
    } finally {
      clearConsumedTempTokens();
    }
  });

  it("login runs dummy bcrypt.compare for non-existent user and calls atomic recordFailedLoginAttempt on wrong password", async () => {
    const origCompare = bcrypt.compare;
    let compareCalls = 0;
    (bcrypt as any).compare = async (plain: string, hash: string) => {
      compareCalls += 1;
      return origCompare.call(bcrypt, plain, hash);
    };

    try {
      const missingRepo: Partial<AuthRepository> = {
        findByEmail: async () => null,
      };
      const svcMissing = new AuthService(missingRepo as AuthRepository);
      await assert.rejects(
        () => svcMissing.login({ email: "missing@local.test", password: "Secret@123" }),
        (err: any) => err instanceof AppError && err.statusCode === 401,
      );
      assert.equal(compareCalls, 1);

      let atomicCalls = 0;
      const hash = await bcrypt.hash("CorrectPass@123", 10);
      const repoWrong: Partial<AuthRepository> = {
        findByEmail: async () =>
          ({
            id: "u-lock-1",
            email: "u@local.test",
            password: hash,
            isActive: true,
            lockedUntil: null,
            failedLoginAttempts: 4,
            roleId: "r-1",
            role: { id: "r-1", name: ROLES.USER },
          }) as any,
        recordFailedLoginAttempt: async () => {
          atomicCalls += 1;
          return {
            failedLoginAttempts: 5,
            lockedUntil: new Date(Date.now() + 15 * 60 * 1000),
          };
        },
        createAuditLog: async () => ({}) as any,
      };
      const svcWrong = new AuthService(repoWrong as AuthRepository);
      await assert.rejects(
        () => svcWrong.login({ email: "u@local.test", password: "WrongPass@123" }),
        (err: any) =>
          err instanceof AppError &&
          err.statusCode === 423 &&
          err.code === ERROR_CODE.ACCOUNT_LOCKED,
      );
      assert.equal(atomicCalls, 1);
    } finally {
      (bcrypt as any).compare = origCompare;
    }
  });

  it("issues refresh tokens with JWT_PURPOSE.REFRESH and blocks replay in Auth2FAService", async () => {
    const rawSecret = "JBSWY3DPEHPK3PXP";
    const userId = "01950000-0000-7000-8000-000000000701";
    const hashedBackup = hashToken("ABCD-1234");
    const mockRepo: Partial<AuthRepository> = {
      findById: async () =>
        ({
          id: userId,
          email: "2fa@local.test",
          fullName: "2FA User",
          isActive: true,
          twoFactorEnabled: true,
          twoFactorSecret: encryptSecret(rawSecret),
          twoFactorBackupCodes: [hashedBackup],
          lockedUntil: null,
          failedLoginAttempts: 0,
          roleId: "role-u",
          role: { id: "role-u", name: ROLES.USER },
          siteIds: [],
        }) as any,
      consumeBackupCodeAtomic: async (_uid, h) => h === hashedBackup,
      saveRefreshToken: async () => ({}) as any,
      findUserDevice: async () => ({ id: "dev-1" }) as any,
      updateUserDeviceLastLogin: async () => ({}) as any,
      createAuditLog: async () => ({}) as any,
    };

    const svc = new AuthService(mockRepo as AuthRepository);
    const validHash = await bcrypt.hash("GoodPass@123", 10);
    (mockRepo as any).findByEmail = async () => ({
      ...(await (mockRepo as any).findById()),
      password: validHash,
    });
    const loginRes = await svc.login({
      email: "2fa@local.test",
      password: "GoodPass@123",
    });
    assert.equal(loginRes.requires2FA, true);
    const tempToken = loginRes.tempToken!;

    clearConsumedTempTokens();
    const twoFaSvc = new Auth2FAService(
      () => mockRepo as AuthRepository,
      async (u) => {
        const refreshToken = jwt.sign(
          { id: u.id, purpose: JWT_PURPOSE.REFRESH, jti: crypto.randomUUID() },
          jwtConfig.refreshSecret,
          { expiresIn: "7d" },
        );
        return {
          accessToken: "acc",
          refreshToken,
          user: { id: u.id, email: u.email || "", fullName: u.fullName, role: u.role.name },
        };
      },
    );

    const code = generateTotpCode(rawSecret);
    const okRes = await twoFaSvc.verify2FALogin({ tempToken, code });
    const decodedRefresh = jwt.decode(okRes.refreshToken!) as any;
    assert.equal(decodedRefresh.purpose, JWT_PURPOSE.REFRESH);

    await assert.rejects(
      () => twoFaSvc.verify2FALogin({ tempToken, code }),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 401 &&
        err.code === ERROR_CODE.TOKEN_INVALID,
    );
  });

  it("enforces siteIds BOLA scoping in UserService.findAll and findById for non-admin callers", async () => {
    const siteA = "01950000-0000-7000-8000-000000000010";
    const siteB = "01950000-0000-7000-8000-000000000020";
    const users = [
      { id: "u-a", email: "a@ppe.vn", siteIds: [siteA], role: { name: ROLES.USER } },
      { id: "u-b", email: "b@ppe.vn", siteIds: [siteB], role: { name: ROLES.USER } },
    ];
    const mockRepo: any = {
      findAll: async () => ({
        data: [...users],
        meta: { page: 1, limit: 20, total: 2, totalPages: 1 },
      }),
      findById: async (id: string) => users.find((u) => u.id === id) || null,
    };
    const svc = new UserService(mockRepo, {} as any, {} as any);
    const manager = { id: "mgr-a", role: ROLES.SAFETY_MANAGER, siteIds: [siteA] };

    await assert.rejects(
      () => svc.findAll({ siteId: siteB }, manager),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 403 &&
        err.code === ERROR_CODE.FORBIDDEN,
    );

    const listed = await svc.findAll({}, manager);
    assert.deepEqual(
      listed.data.map((u: any) => u.id),
      ["u-a"],
    );

    await assert.rejects(
      () => svc.findById("u-b", manager),
      (err: any) =>
        err instanceof AppError &&
        err.statusCode === 403 &&
        err.code === ERROR_CODE.FORBIDDEN,
    );

    const allowed = await svc.findById("u-a", manager);
    assert.equal(allowed.id, "u-a");
  });

  it("guards empty R2_PUBLIC_BASE_URL in updateProfile and falls back R2Service to MinIO publicEndpoint", async () => {
    const origPub = r2Config.publicBaseUrl;
    let updatedAvatar: string | undefined;
    try {
      (r2Config as any).publicBaseUrl = "";
      const minioR2 = new R2Service({
        accountId: "",
        endpoint: "http://ppe-minio:9000",
        publicEndpoint: "https://cdn.example.com",
        bucketName: "ppe-evidences",
        forcePathStyle: true,
        accessKeyId: "minio_admin",
        secretAccessKey: "minio_admin_secret",
      });
      assert.equal(minioR2.getEndpoint(), "http://ppe-minio:9000");
      assert.equal(minioR2.getPublicEndpoint(), "https://cdn.example.com");
      assert.equal(
        minioR2.getPublicUrl("avatars/u-1/pic.webp"),
        "https://cdn.example.com/ppe-evidences/avatars/u-1/pic.webp",
      );
      const putUrl = await minioR2.getPresignedUploadUrl(
        "avatars/u-1/pic.webp",
        "image/webp",
        120,
      );
      assert.ok(putUrl.startsWith("https://cdn.example.com/ppe-evidences/"));

      const uid = "01950000-0000-7000-8000-000000000709";
      const mockRepo: Partial<AuthRepository> = {
        findById: async () => ({ id: uid, email: "u1@test.local" }) as any,
        updateProfile: async (_id, data) => {
          updatedAvatar = data.avatarUrl ?? undefined;
          return {} as any;
        },
      };
      const authSvc = new AuthService(
        mockRepo as AuthRepository,
        undefined,
        minioR2,
      );
      await authSvc.updateProfile(uid, {
        avatarUrl: "https://lh3.googleusercontent.com/a/external-avatar",
      });
      assert.equal(
        updatedAvatar,
        "https://lh3.googleusercontent.com/a/external-avatar",
      );
    } finally {
      (r2Config as any).publicBaseUrl = origPub;
    }
  });

  it("dispatches NotificationDispatcher via EventBus and records FAILED cron digest if all sends fail", async () => {
    const origPublish = eventBus.publish.bind(eventBus);
    const origFeatureEnabled = systemConfigService.isFeatureEnabled.bind(
      systemConfigService,
    );
    const published: Array<{ name: string; payload: any }> = [];
    try {
      (systemConfigService as any).isFeatureEnabled = async () => true;
      (eventBus as any).publish = async (name: string, payload: any) => {
        published.push({ name, payload });
        return "evt-1";
      };

      const sent = await notificationDispatcher.send({
        userId: "u-admin-1",
        channels: [NOTIFICATION_CHANNEL.EMAIL],
        email: {
          toEmail: "admin@smart-ppe.local",
          templateKey: "ACTIVITY_SUMMARY_DIGEST",
          templateData: { period: "Hàng ngày" },
        },
      });
      assert.equal(sent, true);
      assert.equal(published.length, 1);
      assert.equal(published[0].name, EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED);
      assert.equal(published[0].payload.channel, NOTIFICATION_CHANNEL.EMAIL);

      let recordedStatus: string | undefined;
      const mockCronRepo: any = {
        getActivityStats: async () => ({ totalLogins: 1 }),
        findAdminUsers: async () => [{ id: "a-1", email: "admin@smart-ppe.local" }],
        createAuditLog: async (entry: any) => {
          recordedStatus = entry.details?.status;
          return entry;
        },
      };
      const failingNotifier: any = {
        send: async () => {
          throw new Error("queue down");
        },
      };
      const cronSvc = new CronService(
        mockCronRepo,
        undefined,
        undefined,
        failingNotifier,
      );
      const digest = await cronSvc.executeSummaryDigest({ period: "DAILY" });
      assert.equal(digest.failedCount, 1);
      assert.equal(digest.recipientCount, 0);
      assert.equal(recordedStatus, CRON_JOB_STATUS.FAILED);
    } finally {
      (systemConfigService as any).isFeatureEnabled = origFeatureEnabled;
      (eventBus as any).publish = origPublish;
    }
  });

  it("PostgreSQL atomic concurrency: rotateRefreshToken, recordFailedLoginAttempt & consumeBackupCodeAtomic", async (t) => {
    try {
      await prisma.$queryRaw`SELECT 1`;
    } catch {
      t.skip("PostgreSQL unavailable");
      return;
    }

    let role = await prisma.role.findFirst({ where: { name: ROLES.USER } });
    if (!role) {
      t.skip("USER role not seeded");
      return;
    }

    const hashA = hashToken("AAAA-1111");
    const hashB = hashToken("BBBB-2222");
    const user = await prisma.user.create({
      data: {
        email: `idp1-conc-${crypto.randomBytes(4).toString("hex")}@smartppe.local`,
        password: "hash",
        fullName: "Concurrency Test",
        roleId: role.id,
        isActive: true,
        twoFactorEnabled: true,
        twoFactorBackupCodes: [hashA, hashB],
        siteIds: [],
      },
    });
    createdUserIds.push(user.id);

    const repo = new AuthRepository();
    const rawOldToken = `old-rt-${crypto.randomUUID()}`;
    await repo.saveRefreshToken(
      user.id,
      rawOldToken,
      new Date(Date.now() + 60_000),
    );

    // 1. Concurrent refresh token rotation -> 1 rotated, 1 detected reuse & revokes family without P2025
    const [r1, r2] = await Promise.all([
      repo.rotateRefreshToken(user.id, rawOldToken, `new-1-${crypto.randomUUID()}`, new Date(Date.now() + 60_000)),
      repo.rotateRefreshToken(user.id, rawOldToken, `new-2-${crypto.randomUUID()}`, new Date(Date.now() + 60_000)),
    ]);
    const rotatedCount = [r1, r2].filter((r) => r.rotated).length;
    assert.equal(rotatedCount, 1);

    // 2. Concurrent 5x failed login attempts -> exact count 5 and lockedUntil populated
    const lockResults = await Promise.all(
      Array.from({ length: 5 }, () => repo.recordFailedLoginAttempt(user.id, 5, 60_000)),
    );
    const maxAttemptsObserved = Math.max(...lockResults.map((r) => r.failedLoginAttempts));
    assert.equal(maxAttemptsObserved, 5);
    assert.ok(lockResults.some((r) => r.lockedUntil !== null));

    // 3. Concurrent backup code consumption -> only 1 succeeds
    const [c1, c2] = await Promise.all([
      repo.consumeBackupCodeAtomic(user.id, hashA),
      repo.consumeBackupCodeAtomic(user.id, hashA),
    ]);
    assert.equal([c1, c2].filter(Boolean).length, 1);
  });
});
