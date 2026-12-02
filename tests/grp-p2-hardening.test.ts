import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { AuthService } from "../src/modules/auth/auth.service";
import { CronService } from "../src/modules/cron/cron.service";
import { RbacRepository } from "../src/modules/rbac/rbac.repository";
import { RbacController } from "../src/modules/rbac/rbac.controller";
import { HealthService } from "../src/modules/health/health.service";
import { closeSharedRateLimitRedisClient } from "../src/middlewares/rate-limit.middleware";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { CRON_JOB_NAMES } from "../src/common/constants/cron.constant";
import { permissionCacheService } from "../src/common/services/permission-cache.service";

describe("GRP-P2-01/02/03 Identity Service Hardening", () => {
  it("AuthService.getMe() returns full PERMISSIONS for ADMIN matching JWT payload", async () => {
    const adminUser = {
      id: "018f0000-0000-7000-8000-000000000010",
      email: "admin@smartppe.local",
      fullName: "Admin",
      avatarUrl: null,
      phoneNumber: null,
      roleId: "role-admin",
      role: { name: ROLES.ADMIN },
      siteIds: [],
      isActive: true,
      twoFactorEnabled: false,
      mustChangePassword: false,
      createdAt: new Date(),
    };

    const origGetRolePerms = permissionCacheService.getRolePermissions.bind(
      permissionCacheService,
    );
    // Simulate DB/cache having only a subset of permissions
    (permissionCacheService as any).getRolePermissions = async () =>
      new Set([PERMISSIONS.USER_READ]);

    try {
      const authService = new AuthService(
        {
          findProfileById: async () => adminUser,
          findById: async () => adminUser,
        } as any,
      );
      const me = await authService.getMe(adminUser.id);
      assert.deepStrictEqual(me.permissions, Object.values(PERMISSIONS));
    } finally {
      (permissionCacheService as any).getRolePermissions = origGetRolePerms;
    }
  });

  it("AuthService transactional outbox propagates errors instead of swallowing inside $transaction", async () => {
    const authService = new AuthService(
      {
        findByEmail: async () => null,
        findRoleByName: async () => ({ id: "role-user", name: ROLES.USER }),
        registerUserWithVerification: async (
          _u: any,
          _t: any,
          _e: any,
          afterCreate: (tx: any, user: any) => Promise<void>,
        ) => {
          await afterCreate({}, { id: "usr-1" });
        },
      } as any,
      undefined,
      undefined,
      undefined,
      undefined,
      {
        publish: async () => {
          throw new Error("Outbox insert failed");
        },
      } as any,
    );

    await assert.rejects(
      () =>
        authService.register({
          email: "newuser@smartppe.local",
          password: "StrongPassword123!",
          fullName: "Test",
        }),
      /Outbox insert failed/,
    );
  });

  it("CronService rethrows DB config errors on mutating paths (toggleJob / syncSchedulers)", async () => {
    const cronService = new CronService(
      {
        findAllJobConfigs: async () => {
          throw new Error("DB unreachable");
        },
      } as any,
      {} as any,
    );

    await assert.rejects(
      () => cronService.syncSchedulers(),
      /DB unreachable/,
    );
    await assert.rejects(
      () => cronService.toggleJob(CRON_JOB_NAMES.CLEANUP_EXPIRED_TOKENS),
      /DB unreachable/,
    );
  });

  it("RbacController sets Deprecation headers on /rbac/audit-logs and searchAuditLogsFts uses VN TZ bounds", async () => {
    let capturedHeaders: Record<string, string> = {};
    const controller = new RbacController({
      findAllAuditLogs: async () => ({ data: [], meta: { total: 0 } }),
    } as any);

    await controller.findAllAuditLogs(
      { query: {} } as any,
      {
        setHeader: (k: string, v: string) => {
          capturedHeaders[k] = v;
        },
        json: () => {},
      } as any,
      (err?: any) => {
        if (err) throw err;
      },
    );

    assert.equal(capturedHeaders["Deprecation"], "true");
    assert.match(capturedHeaders["Link"], /\/api\/v1\/audit-logs/);

    const repoSrc = fs.readFileSync(
      path.resolve(process.cwd(), "src/modules/rbac/rbac.repository.ts"),
      "utf8",
    );
    assert.equal(repoSrc.includes("end.setHours(23, 59, 59, 999)"), false);
  });

  it("Dockerfile uses pnpm-lock.yaml with --frozen-lockfile and Redis cleanup helpers exist", async () => {
    const dockerfile = fs.readFileSync(
      path.resolve(process.cwd(), "Dockerfile"),
      "utf8",
    );
    assert.match(dockerfile, /COPY package\.json pnpm-lock\.yaml \.\//);
    assert.match(dockerfile, /pnpm install --frozen-lockfile/);

    const healthSvc = new HealthService({} as any);
    await healthSvc.close();
    await closeSharedRateLimitRedisClient();
  });
});
