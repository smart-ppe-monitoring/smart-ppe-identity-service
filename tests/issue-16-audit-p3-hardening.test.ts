import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import IORedis from "ioredis";
import { envConfig } from "../src/config/env.config";
import { r2Config } from "../src/config/r2.config";
import { prisma } from "../src/database/prisma.client";
import { errorMiddleware } from "../src/middlewares/error.middleware";
import {
  MAINTENANCE_REDIS_KEY,
  MAINTENANCE_STATUS,
} from "../src/common/constants/maintenance.constant";
import {
  SYSTEM_CONFIG_CATEGORY,
  SYSTEM_CONFIG_REDACTED_VALUE,
} from "../src/common/constants/system-config.constant";
import { CRON_CONFIG_CATEGORY } from "../src/common/constants/cron.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { AppError } from "../src/common/errors/app-error";
import { permissionCacheService } from "../src/common/services/permission-cache.service";
import { maintenanceRepository } from "../src/modules/maintenance/maintenance.repository";
import { MaintenanceCacheService } from "../src/common/services/maintenance-cache.service";
import { MaintenanceService } from "../src/modules/maintenance/maintenance.service";
import { RbacService } from "../src/modules/rbac/rbac.service";
import { RbacController } from "../src/modules/rbac/rbac.controller";
import { userRepository } from "../src/modules/users/user.repository";
import { UserService } from "../src/modules/users/user.service";
import { UserController } from "../src/modules/users/user.controller";
import {
  createUserSchema,
  updateUserSchema,
} from "../src/modules/users/user.validation";
import { SystemConfigService } from "../src/modules/system-config/system-config.service";
import { SystemConfigController } from "../src/modules/system-config/system-config.controller";
import { apiKeyAuthMiddleware } from "../src/middlewares/api-key.middleware";
import { requireAnyPermission } from "../src/middlewares/permission.middleware";
import integrationRouter from "../src/modules/integration/integration.route";
import { IntegrationRepository } from "../src/modules/integration/integration.repository";

describe("Issue #16: Audit P3 Hardening Regression Suite", () => {
  const siteA = "018f0000-0000-7000-8000-0000000000a1";
  const siteB = "018f0000-0000-7000-8000-0000000000b2";
  const adminRoleId = "018f0000-0000-7000-8000-000000000101";
  const operatorRoleId = "018f0000-0000-7000-8000-000000000102";
  const userRoleId = "018f0000-0000-7000-8000-000000000103";

  beforeEach(() => {
    permissionCacheService.clear();
  });

  // ── Test 1 ────────────────────────────────────────────────────────────────
  describe("1. Redis 'system:maintenance' Sync for Satellite Services", () => {
    it("syncs JSON payload on enableMaintenance / updateConfig(READ_ONLY), deletes on disable/ONLINE, and warms up", async () => {
      const redisStore = new Map<string, string>();
      const fakeRedis = {
        set: async (key: string, val: string) => {
          redisStore.set(key, val);
          return "OK";
        },
        del: async (...keys: string[]) => {
          let count = 0;
          for (const k of keys) {
            if (redisStore.delete(k)) count += 1;
          }
          return count;
        },
      };

      let dbConfig: any = {
        id: "maint-1",
        key: "DEFAULT",
        enabled: false,
        status: MAINTENANCE_STATUS.ONLINE,
        title: "Hệ thống đang bảo trì",
        message: "Đang bảo trì định kỳ",
        startAt: null,
        estimatedEndAt: null,
        bypassPermissions: [PERMISSIONS.MAINTENANCE_MANAGE],
        bypassRoles: [ROLES.ADMIN],
        bypassIps: [],
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const fakeRepo = {
        getOrCreateDefaultConfig: async () => ({ ...dbConfig }),
        updateConfig: async (_key: string, patch: any) => {
          dbConfig = { ...dbConfig, ...patch, updatedAt: new Date() };
          return { ...dbConfig };
        },
        createAuditLog: async () => ({}),
      };

      const cacheService = new MaintenanceCacheService();
      (cacheService as any).redisPublisher = fakeRedis;
      const service = new MaintenanceService(fakeRepo as any, cacheService);

      // 1) enableMaintenance -> writes system:maintenance JSON
      const futureEnd = new Date(Date.now() + 3600_000).toISOString();
      await service.enableMaintenance({
        status: MAINTENANCE_STATUS.MAINTENANCE,
        title: "Nâng cấp DB",
        message: "Quay lại sau 15 phút",
        estimatedEndAt: futureEnd,
      });

      const rawEnabled = redisStore.get(MAINTENANCE_REDIS_KEY);
      assert.ok(rawEnabled, "Expected system:maintenance key in Redis");
      const parsedEnabled = JSON.parse(rawEnabled);
      assert.equal(parsedEnabled.enabled, true);
      assert.equal(parsedEnabled.status, MAINTENANCE_STATUS.MAINTENANCE);
      assert.equal(parsedEnabled.title, "Nâng cấp DB");
      assert.equal(parsedEnabled.message, "Quay lại sau 15 phút");
      assert.ok(typeof parsedEnabled.startAt === "string");
      assert.equal(parsedEnabled.estimatedEndAt, futureEnd);

      // 2) updateConfig(READ_ONLY) -> updates system:maintenance JSON
      await service.updateConfig({ status: MAINTENANCE_STATUS.READ_ONLY });
      const parsedReadOnly = JSON.parse(
        redisStore.get(MAINTENANCE_REDIS_KEY) || "{}",
      );
      assert.equal(parsedReadOnly.enabled, true);
      assert.equal(parsedReadOnly.status, MAINTENANCE_STATUS.READ_ONLY);

      // 3) disableMaintenance -> deletes system:maintenance
      await service.disableMaintenance({ actorId: "admin-1" });
      assert.equal(redisStore.has(MAINTENANCE_REDIS_KEY), false);

      // 4) Re-enable via updateConfig then turn ONLINE via updateConfig -> deletes
      await service.updateConfig({ status: MAINTENANCE_STATUS.MAINTENANCE });
      assert.equal(redisStore.has(MAINTENANCE_REDIS_KEY), true);
      await service.updateConfig({ status: MAINTENANCE_STATUS.ONLINE });
      assert.equal(redisStore.has(MAINTENANCE_REDIS_KEY), false);

      // 5) warmUp loads persisted DB maintenance state and syncs into Redis on startup
      dbConfig = {
        ...dbConfig,
        enabled: true,
        status: MAINTENANCE_STATUS.MAINTENANCE,
        startAt: new Date(),
      };
      cacheService.clear();
      const origGetOrCreate = maintenanceRepository.getOrCreateDefaultConfig;
      maintenanceRepository.getOrCreateDefaultConfig = async () => ({
        ...dbConfig,
      });
      try {
        await cacheService.warmUp("DEFAULT", fakeRedis);
      } finally {
        maintenanceRepository.getOrCreateDefaultConfig = origGetOrCreate;
      }
      const parsedWarm = JSON.parse(
        redisStore.get(MAINTENANCE_REDIS_KEY) || "{}",
      );
      assert.equal(parsedWarm.enabled, true);
      assert.equal(parsedWarm.status, MAINTENANCE_STATUS.MAINTENANCE);
    });

    it("live Redis round-trip (optional when local Redis is reachable) sets and deletes system:maintenance", async (t) => {
      if (!envConfig.redis.enabled) {
        t.skip("REDIS_ENABLED is false");
        return;
      }
      const probe = new IORedis({
        host: envConfig.redis.host,
        port: envConfig.redis.port,
        password: envConfig.redis.password,
        lazyConnect: true,
        connectTimeout: 1000,
        maxRetriesPerRequest: 1,
        retryStrategy: () => null,
      });

      let connected = false;
      let previousVal: string | null = null;
      try {
        await probe.connect();
        await probe.ping();
        connected = true;
        previousVal = await probe.get(MAINTENANCE_REDIS_KEY);
      } catch {
        probe.disconnect();
        t.skip("Local Redis is not reachable");
        return;
      }

      const cacheService = new MaintenanceCacheService();
      try {
        const activeCfg: any = {
          id: "maint-live",
          key: "DEFAULT",
          enabled: true,
          status: MAINTENANCE_STATUS.MAINTENANCE,
          title: "Live Sync Test",
          message: "Live Sync Msg",
          startAt: new Date(),
          estimatedEndAt: null,
          bypassPermissions: [],
          bypassRoles: [ROLES.ADMIN],
          bypassIps: [],
          createdAt: new Date(),
          updatedAt: new Date(),
        };
        await cacheService.syncRedisState(activeCfg, probe);
        const stored = await probe.get(MAINTENANCE_REDIS_KEY);
        assert.ok(stored);
        assert.equal(JSON.parse(stored).enabled, true);

        await cacheService.syncRedisState(
          {
            ...activeCfg,
            enabled: false,
            status: MAINTENANCE_STATUS.ONLINE,
            startAt: null,
          },
          probe,
        );
        const afterClear = await probe.get(MAINTENANCE_REDIS_KEY);
        assert.equal(afterClear, null);
      } finally {
        if (connected) {
          if (previousVal !== null) {
            await probe.set(MAINTENANCE_REDIS_KEY, previousVal);
          } else {
            await probe.del(MAINTENANCE_REDIS_KEY);
          }
          await probe.quit();
        }
        await cacheService.close();
      }
    });
  });

  // ── Test 2 & Test 3 ───────────────────────────────────────────────────────
  describe("2 & 3. RBAC Non-Admin Demotion Guard & RbacController DI", () => {
    it("blocks non-admin with USER_ROLE_ASSIGN from demoting ADMIN even when 2 active admins exist", async () => {
      const originalFindRoleById = RbacService.prototype.findRoleById;
      const originalFindUser = (RbacService.prototype as any)
        .findUserForRoleCheck;
      const originalAssign = (RbacService.prototype as any).assignRoleForUser;
      const originalCountAdmins = userRepository.countActiveAdmins;
      const originalGetRolePermissions = permissionCacheService.getRolePermissions;

      (permissionCacheService as any).cache.set(userRoleId, {
        permissions: new Set([PERMISSIONS.NOTIFICATION_READ]),
        expiresAt: Date.now() + 60_000,
      });
      (permissionCacheService as any).cache.set(operatorRoleId, {
        permissions: new Set([PERMISSIONS.USER_ROLE_ASSIGN]),
        expiresAt: Date.now() + 60_000,
      });

      const roles: Record<string, any> = {
        [adminRoleId]: { id: adminRoleId, name: ROLES.ADMIN },
        [operatorRoleId]: { id: operatorRoleId, name: ROLES.SAFETY_MANAGER },
        [userRoleId]: { id: userRoleId, name: ROLES.USER },
      };
      const users: Record<string, any> = {
        "admin-target": {
          id: "admin-target",
          email: "admin1@ppe.local",
          roleId: adminRoleId,
          role: roles[adminRoleId],
          isActive: true,
          deletedAt: null,
        },
        "admin-actor": {
          id: "admin-actor",
          email: "admin2@ppe.local",
          roleId: adminRoleId,
          role: roles[adminRoleId],
          isActive: true,
          deletedAt: null,
        },
        "operator-actor": {
          id: "operator-actor",
          email: "op@ppe.local",
          roleId: operatorRoleId,
          role: roles[operatorRoleId],
          isActive: true,
          deletedAt: null,
        },
      };

      const rbacService = new RbacService({
        createAuditLog: async () => ({}),
      } as any);
      RbacService.prototype.findRoleById = async (id: string) => roles[id];
      (RbacService.prototype as any).findUserForRoleCheck = async (
        id: string,
      ) => users[id] || null;
      (RbacService.prototype as any).assignRoleForUser = async (
        id: string,
        roleId: string,
      ) => {
        users[id] = { ...users[id], roleId, role: roles[roleId] };
        return users[id];
      };
      (userRepository as any).countActiveAdmins = async () => 2;
      permissionCacheService.getRolePermissions = async () => new Set<string>();

      try {
        // Non-admin holding USER_ROLE_ASSIGN tries to demote ADMIN -> USER -> 403
        await assert.rejects(
          () =>
            rbacService.assignUserRole("admin-target", userRoleId, {
              actorId: "operator-actor",
            }),
          (err: any) =>
            err instanceof AppError &&
            err.statusCode === 403 &&
            err.code === ERROR_CODE.FORBIDDEN,
        );
        assert.equal(users["admin-target"].roleId, adminRoleId);

        // Missing actorId also blocked 403
        await assert.rejects(
          () => rbacService.assignUserRole("admin-target", userRoleId),
          (err: any) =>
            err instanceof AppError &&
            err.statusCode === 403 &&
            err.code === ERROR_CODE.FORBIDDEN,
        );

        // True ADMIN CAN demote another ADMIN when 2+ active admins exist
        const demoted = await rbacService.assignUserRole(
          "admin-target",
          userRoleId,
          { actorId: "admin-actor" },
        );
        assert.equal(demoted.roleId, userRoleId);

        // Sole ADMIN demotion guard (400) remains intact for true ADMIN
        users["admin-target"].roleId = adminRoleId;
        users["admin-target"].role = roles[adminRoleId];
        (userRepository as any).countActiveAdmins = async () => 1;
        await assert.rejects(
          () =>
            rbacService.assignUserRole("admin-target", userRoleId, {
              actorId: "admin-actor",
            }),
          (err: any) =>
            err instanceof AppError &&
            err.statusCode === 400 &&
            err.code === ERROR_CODE.VALIDATION_ERROR,
        );
      } finally {
        RbacService.prototype.findRoleById = originalFindRoleById;
        (RbacService.prototype as any).findUserForRoleCheck = originalFindUser;
        (RbacService.prototype as any).assignRoleForUser = originalAssign;
        (userRepository as any).countActiveAdmins = originalCountAdmins;
        permissionCacheService.getRolePermissions = originalGetRolePermissions;
      }
    });

    it("RbacController accepts injected mock service via constructor DI without touching DB", async () => {
      let called = false;
      const controller = new RbacController({
        findAllRoles: async () => {
          called = true;
          return { data: [], meta: { total: 0 } };
        },
      } as any);

      let bodyOut: any = null;
      await controller.findAllRoles(
        { query: {} } as any,
        {
          json: (payload: any) => {
            bodyOut = payload;
          },
        } as any,
        (err?: any) => {
          if (err) throw err;
        },
      );

      assert.equal(called, true);
      assert.deepEqual(bodyOut, {
        success: true,
        data: [],
        meta: { total: 0 },
      });
    });
  });

  // ── Test 4 ────────────────────────────────────────────────────────────────
  describe("4. User API Cross-Site BOLA Enforcement Across All 9 Endpoints", () => {
    it("blocks cross-site access on summary, create, update, softDelete, restore, resetPassword, sessions & devices", async () => {
      const actorSiteA = {
        id: "mgr-site-a",
        roleId: operatorRoleId,
        role: ROLES.SAFETY_MANAGER,
        siteId: siteA,
        siteIds: [siteA],
      };
      const actorNoSites = {
        id: "mgr-empty",
        roleId: operatorRoleId,
        role: ROLES.SAFETY_MANAGER,
        siteId: null,
        siteIds: [],
      };
      const userSiteB = {
        id: "user-site-b",
        email: "b@ppe.vn",
        roleId: userRoleId,
        role: { id: userRoleId, name: ROLES.USER },
        siteIds: [siteB],
        isActive: true,
        deletedAt: null,
        emailVerifiedAt: new Date(),
      };
      const deletedUserSiteB = {
        ...userSiteB,
        id: "deleted-user-b",
        deletedAt: new Date(),
      };

      const summaryCalls: Array<string[] | undefined> = [];
      const createdPayloads: any[] = [];
      const mockRepo: any = {
        getSummary: async (allowed?: string[]) => {
          summaryCalls.push(allowed);
          return {
            total: 1,
            active: 1,
            twoFactor: 0,
            locked: 0,
            byRole: { [ROLES.USER]: 1 },
          };
        },
        findById: async (id: string) => {
          if (id === userSiteB.id) return { ...userSiteB };
          if (id === actorSiteA.id) return { ...actorSiteA, role: { id: operatorRoleId, name: ROLES.SAFETY_MANAGER } };
          return null;
        },
        findWithDeleted: async (id: string) =>
          id === deletedUserSiteB.id ? { ...deletedUserSiteB } : null,
        findByEmail: async () => null,
        findRoleById: async (id: string) =>
          id === userRoleId ? { id: userRoleId, name: ROLES.USER } : null,
        create: async (data: any) => {
          createdPayloads.push(data);
          return { id: "new-user-a", ...data };
        },
        findSessionsByUserId: async () => [
          {
            id: "sess-b",
            userAgent: "Mozilla/5.0",
            ipAddress: "10.0.0.1",
            createdAt: new Date(),
            expiresAt: new Date(),
          },
        ],
        findDevicesByUserId: async () => [
          {
            id: "dev-b",
            deviceName: "Laptop B",
            ipAddress: "10.0.0.2",
            lastLoginAt: new Date(),
            createdAt: new Date(),
          },
        ],
      };

      const service = new UserService(mockRepo, {} as any, {} as any);
      const controller = new UserController(service);

      // 4.1 getSummary scopes to actor's siteIds; empty siteIds returns zeros cleanly
      let summaryRes: any = null;
      await controller.getSummary(
        { user: actorSiteA } as any,
        { json: (d: any) => (summaryRes = d) } as any,
        (err?: any) => {
          if (err) throw err;
        },
      );
      assert.deepEqual(summaryCalls[0], [siteA]);
      assert.equal(summaryRes.data.total, 1);

      const emptySummary = await service.getSummary(actorNoSites);
      assert.deepEqual(emptySummary, {
        total: 0,
        active: 0,
        twoFactor: 0,
        locked: 0,
        byRole: {},
      });

      // 4.2 POST /users blocks non-admin assigning foreign siteIds or empty []
      await assert.rejects(
        () =>
          service.create(
            {
              email: "CrossSite@ppe.vn",
              password: "Password@123",
              roleId: userRoleId,
              siteIds: [siteB],
            },
            actorSiteA.id,
            actorSiteA,
          ),
        (err: any) =>
          err instanceof AppError &&
          err.statusCode === 403 &&
          err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () =>
          service.create(
            {
              email: "EmptySite@ppe.vn",
              password: "Password@123",
              roleId: userRoleId,
              siteIds: [],
            },
            actorSiteA.id,
            actorSiteA,
          ),
        (err: any) =>
          err instanceof AppError &&
          err.statusCode === 403 &&
          err.code === ERROR_CODE.FORBIDDEN,
      );

      // Creating without explicit siteIds scopes default to [siteA] and lowercases email
      await service.create(
        {
          email: "  NewStaff@PPE.VN ",
          password: "Password@123",
          roleId: userRoleId,
        },
        actorSiteA.id,
        actorSiteA,
      );
      assert.equal(createdPayloads[0].email, "newstaff@ppe.vn");
      assert.deepEqual(createdPayloads[0].siteIds, [siteA]);

      // 4.3 All :id/* endpoints block cross-site access with 403 FORBIDDEN via UserController
      const crossSiteCalls: Array<() => Promise<unknown>> = [
        () =>
          new Promise((_, rej) =>
            controller.update(
              { params: { id: userSiteB.id }, body: { fullName: "X" }, user: actorSiteA } as any,
              { json: () => {} } as any,
              rej,
            ),
          ),
        () =>
          new Promise((_, rej) =>
            controller.softDelete(
              { params: { id: userSiteB.id }, user: actorSiteA, ip: "127.0.0.1", headers: {} } as any,
              { json: () => {} } as any,
              rej,
            ),
          ),
        () =>
          new Promise((_, rej) =>
            controller.restore(
              { params: { id: deletedUserSiteB.id }, user: actorSiteA, ip: "127.0.0.1", headers: {} } as any,
              { json: () => {} } as any,
              rej,
            ),
          ),
        () =>
          new Promise((_, rej) =>
            controller.adminResetPassword(
              { params: { id: userSiteB.id }, body: {}, user: actorSiteA, ip: "127.0.0.1", headers: {} } as any,
              { json: () => {} } as any,
              rej,
            ),
          ),
        () =>
          new Promise((_, rej) =>
            controller.getUserSessions(
              { params: { id: userSiteB.id }, user: actorSiteA } as any,
              { json: () => {} } as any,
              rej,
            ),
          ),
        () =>
          new Promise((_, rej) =>
            controller.revokeUserSession(
              { params: { id: userSiteB.id, sessionId: "sess-b" }, user: actorSiteA, ip: "127.0.0.1", headers: {} } as any,
              { json: () => {} } as any,
              rej,
            ),
          ),
        () =>
          new Promise((_, rej) =>
            controller.revokeAllUserSessions(
              { params: { id: userSiteB.id }, user: actorSiteA, ip: "127.0.0.1", headers: {} } as any,
              { json: () => {} } as any,
              rej,
            ),
          ),
        () =>
          new Promise((_, rej) =>
            controller.getUserDevices(
              { params: { id: userSiteB.id }, user: actorSiteA } as any,
              { json: () => {} } as any,
              rej,
            ),
          ),
        () =>
          new Promise((_, rej) =>
            controller.deleteUserDevice(
              { params: { id: userSiteB.id, deviceId: "dev-b" }, user: actorSiteA, ip: "127.0.0.1", headers: {} } as any,
              { json: () => {} } as any,
              rej,
            ),
          ),
      ];

      for (const invoke of crossSiteCalls) {
        await assert.rejects(
          invoke,
          (err: any) =>
            err instanceof AppError &&
            err.statusCode === 403 &&
            err.code === ERROR_CODE.FORBIDDEN,
        );
      }
    });

    it("live PostgreSQL UserRepository.getSummary(allowedSiteIds) filters SQL counts by site_ids overlap", async (t) => {
      try {
        await prisma.$queryRaw`SELECT 1`;
      } catch {
        t.skip("Local PostgreSQL ppe_identity_db is not reachable");
        return;
      }

      const empty = await userRepository.getSummary([]);
      assert.equal(empty.total, 0);

      const zeroOverlap = await userRepository.getSummary([
        "018f9999-9999-7999-8999-999999999999",
      ]);
      assert.equal(zeroOverlap.total, 0);
      assert.deepEqual(zeroOverlap.byRole, {});
    });
  });

  // ── Test 5 & Test 7 ───────────────────────────────────────────────────────
  describe("5 & 7. Email Normalization, updateUserSchema Nullable Phone & Avatar Traversal Guard", () => {
    it("createUserSchema trims and lowercases emails; updateUserSchema accepts '' and null phoneNumber -> null", async () => {
      const parsedCreate = createUserSchema.parse({
        email: "  Admin.User+PPE@Example.COM ",
        password: "StrongPassword123!",
        roleId: userRoleId,
      });
      assert.equal(parsedCreate.email, "admin.user+ppe@example.com");

      const parsedEmptyPhone = updateUserSchema.parse({ phoneNumber: "" });
      assert.equal(parsedEmptyPhone.phoneNumber, "");
      const parsedNullPhone = updateUserSchema.parse({ phoneNumber: null });
      assert.equal(parsedNullPhone.phoneNumber, null);

      const testUserId = "018f0000-0000-7000-8000-000000000301";
      const updatePayloads: any[] = [];
      const svc = new UserService(
        {
          findById: async () => ({
            id: testUserId,
            isActive: true,
            emailVerifiedAt: new Date(),
            role: { name: ROLES.USER },
          }),
          update: async (_id: string, payload: any) => {
            updatePayloads.push(payload);
            return { id: testUserId, ...payload };
          },
        } as any,
        {} as any,
        {} as any,
      );

      await svc.update(testUserId, { phoneNumber: "" });
      await svc.update(testUserId, { phoneNumber: null });
      assert.equal(updatePayloads[0].phoneNumber, null);
      assert.equal(updatePayloads[1].phoneNumber, null);
    });

    it("UserService.softDelete blocks avatar path traversal and foreign hosts before deleting R2 object", async () => {
      const origBase = r2Config.publicBaseUrl;
      r2Config.publicBaseUrl = "https://pub-r2.smart-ppe.com";

      const targetId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
      const otherId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
      const deletedKeys: string[] = [];

      let currentAvatar: string | null = null;
      const mockRepo: any = {
        findById: async (id: string) => ({
          id,
          email: "u@ppe.vn",
          avatarUrl: currentAvatar,
          isActive: true,
          role: { name: ROLES.USER },
        }),
        softDelete: async () => [{ id: targetId, deletedAt: new Date() }],
        createAuditLog: async () => ({}),
      };
      const mockR2: any = {
        getPublicBaseUrl: () => "https://pub-r2.smart-ppe.com",
        deleteFile: async (k: string) => {
          deletedKeys.push(k);
        },
      };
      const svc = new UserService(
        mockRepo,
        { publish: async () => {} } as any,
        mockR2,
      );

      try {
        const maliciousUrls = [
          `https://pub-r2.smart-ppe.com/avatars/${targetId}/../${otherId}/1700000000000.png`,
          `https://pub-r2.smart-ppe.com/avatars/${targetId}/%2e%2e/${otherId}/1700000000000.png`,
          `https://pub-r2.smart-ppe.com/avatars/${targetId}\\secret.png`,
          `https://evil.example.com/avatars/${targetId}/1700000000000.png`,
          `https://pub-r2.smart-ppe.com/avatars/${otherId}/1700000000000.png`,
          `https://pub-r2.smart-ppe.com/avatars/${targetId}/arbitrary-name.png`,
        ];

        for (const url of maliciousUrls) {
          currentAvatar = url;
          await svc.softDelete(targetId, "admin-1");
        }
        assert.equal(deletedKeys.length, 0);

        currentAvatar = `https://pub-r2.smart-ppe.com/avatars/${targetId}/1700000000123.png`;
        await svc.softDelete(targetId, "admin-1");
        assert.deepEqual(deletedKeys, [
          `avatars/${targetId}/1700000000123.png`,
        ]);
      } finally {
        r2Config.publicBaseUrl = origBase;
      }
    });
  });

  // ── Test 6 & Test 9 ───────────────────────────────────────────────────────
  describe("6 & 9. Protect cron.* in toggleFeatureFlag & Redact SECURITY Configs for Read-Only Viewers", () => {
    it("toggleFeatureFlag rejects cron.job.* keys and CRON_JOB category records with 400 VALIDATION_ERROR", async () => {
      let wrote = false;
      const service = new SystemConfigService({
        findByKey: async (key: string) =>
          key === "alias.cron.record"
            ? {
                id: "cfg-cron",
                key,
                category: CRON_CONFIG_CATEGORY,
                value: {},
                isPublic: false,
              }
            : null,
        create: async () => {
          wrote = true;
          return {};
        },
        update: async () => {
          wrote = true;
          return {};
        },
      } as any);

      await assert.rejects(
        () =>
          service.toggleFeatureFlag("cron.job.cleanup_tokens", {
            enabled: false,
          }),
        (err: any) =>
          err instanceof AppError &&
          err.statusCode === 400 &&
          err.code === ERROR_CODE.VALIDATION_ERROR,
      );

      await assert.rejects(
        () => service.toggleFeatureFlag("alias.cron.record", { enabled: false }),
        (err: any) =>
          err instanceof AppError &&
          err.statusCode === 400 &&
          err.code === ERROR_CODE.VALIDATION_ERROR,
      );

      assert.equal(wrote, false);
    });

    it("SystemConfigController masks SECURITY category values for read-only users without SYSTEM_CONFIG_MANAGE", async () => {
      const secRecord = {
        id: "cfg-sec-1",
        key: "security.hmac_secret",
        value: "super-secret-value",
        category: SYSTEM_CONFIG_CATEGORY.SECURITY,
        isPublic: false,
      };
      const genRecord = {
        id: "cfg-gen-1",
        key: "app.name",
        value: "Smart PPE",
        category: SYSTEM_CONFIG_CATEGORY.GENERAL,
        isPublic: true,
      };

      const service = new SystemConfigService({
        findAll: async () => ({
          data: [secRecord, genRecord],
          meta: { page: 1, limit: 20, total: 2, totalPages: 1 },
        }),
        findByKey: async (key: string) =>
          key === secRecord.key ? secRecord : genRecord,
      } as any);
      const controller = new SystemConfigController(service);

      const readOnlyRoleId = "018f0000-0000-7000-8000-000000000201";
      (permissionCacheService as any).cache.set(readOnlyRoleId, {
        permissions: new Set([PERMISSIONS.SYSTEM_CONFIG_READ]),
        expiresAt: Date.now() + 60_000,
      });

      let listPayload: any = null;
      await controller.findAll(
        {
          query: {},
          user: { id: "u-ro", role: ROLES.SAFETY_MANAGER, roleId: readOnlyRoleId },
        } as any,
        { json: (d: any) => (listPayload = d) } as any,
        (err?: any) => {
          if (err) throw err;
        },
      );
      assert.equal(listPayload.data[0].value, SYSTEM_CONFIG_REDACTED_VALUE);
      assert.equal(listPayload.data[1].value, "Smart PPE");

      let keyPayloadRo: any = null;
      await controller.findByKey(
        {
          params: { key: secRecord.key },
          user: {
            id: "u-ro2",
            role: ROLES.SAFETY_MANAGER,
            permissions: [PERMISSIONS.SYSTEM_CONFIG_READ],
          },
        } as any,
        { json: (d: any) => (keyPayloadRo = d) } as any,
        (err?: any) => {
          if (err) throw err;
        },
      );
      assert.equal(keyPayloadRo.data.value, SYSTEM_CONFIG_REDACTED_VALUE);

      // ADMIN & SYSTEM_CONFIG_MANAGE holder see unmasked values
      let keyPayloadMgr: any = null;
      await controller.findByKey(
        {
          params: { key: secRecord.key },
          user: {
            id: "u-mgr",
            role: ROLES.SAFETY_MANAGER,
            permissions: [
              PERMISSIONS.SYSTEM_CONFIG_READ,
              PERMISSIONS.SYSTEM_CONFIG_MANAGE,
            ],
          },
        } as any,
        { json: (d: any) => (keyPayloadMgr = d) } as any,
        (err?: any) => {
          if (err) throw err;
        },
      );
      assert.equal(keyPayloadMgr.data.value, "super-secret-value");

      let keyPayloadAdmin: any = null;
      await controller.findByKey(
        {
          params: { key: secRecord.key },
          user: { id: "u-admin", role: ROLES.ADMIN, roleId: adminRoleId },
        } as any,
        { json: (d: any) => (keyPayloadAdmin = d) } as any,
        (err?: any) => {
          if (err) throw err;
        },
      );
      assert.equal(keyPayloadAdmin.data.value, "super-secret-value");
    });
  });

  // ── Test 8 ────────────────────────────────────────────────────────────────
  describe("8. Removed Demo Trigger Route & Scoped API Key Enforcement", () => {
    it("returns 404 for removed POST /api/v1/integration/jobs/trigger and enforces scoped permissions without ADMIN bypass", async () => {
      const originalFindByKeyHash =
        IntegrationRepository.prototype.findApiKeyByKeyHash;
      const originalUpdateLastUsed =
        IntegrationRepository.prototype.updateApiKeyLastUsed;

      let activePerms: string[] = [];
      let handlerCalls = 0;

      IntegrationRepository.prototype.findApiKeyByKeyHash = async () =>
        ({
          id: "ak-test-1",
          name: "Scoped Key",
          prefix: "ak_test",
          permissions: activePerms,
          isActive: true,
          expiresAt: null,
          lastUsedAt: new Date(),
          user: {
            id: "u-admin-owner",
            email: "owner@ppe.vn",
            isActive: true,
            deletedAt: null,
            roleId: adminRoleId,
            role: { id: adminRoleId, name: ROLES.ADMIN },
          },
        }) as any;
      IntegrationRepository.prototype.updateApiKeyLastUsed = async () =>
        ({}) as any;

      const testApp = express();
      testApp.use(express.json());
      testApp.use("/api/v1/integration", integrationRouter);
      testApp.post(
        "/api/v1/scoped-test",
        apiKeyAuthMiddleware,
        requireAnyPermission(
          PERMISSIONS.WEBHOOK_MANAGE,
          PERMISSIONS.API_KEY_MANAGE,
        ),
        (_req, res) => {
          handlerCalls += 1;
          res.status(200).json({ success: true });
        },
      );
      testApp.use(errorMiddleware);

      const server = http.createServer(testApp);
      await new Promise<void>((resolve) =>
        server.listen(0, "127.0.0.1", resolve),
      );
      const port = (server.address() as AddressInfo).port;

      try {
        // Removed demo endpoint must return 404
        const resRemoved = await fetch(
          `http://127.0.0.1:${port}/api/v1/integration/jobs/trigger`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ taskName: "sync_report" }),
          },
        );
        assert.equal(resRemoved.status, 404);

        // Empty API key permissions must fail with 403 (no ADMIN bypass for API keys!)
        activePerms = [];
        const resEmpty = await fetch(
          `http://127.0.0.1:${port}/api/v1/scoped-test`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-API-Key": "ak_empty_perms_secret",
            },
            body: JSON.stringify({}),
          },
        );
        assert.equal(resEmpty.status, 403);
        assert.equal(handlerCalls, 0);

        // API key with WEBHOOK_MANAGE passes 200
        activePerms = [PERMISSIONS.WEBHOOK_MANAGE];
        const resWebhook = await fetch(
          `http://127.0.0.1:${port}/api/v1/scoped-test`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-API-Key": "ak_webhook_perms_secret",
            },
            body: JSON.stringify({}),
          },
        );
        assert.equal(resWebhook.status, 200);
        assert.equal(handlerCalls, 1);

        // API key with API_KEY_MANAGE passes 200
        activePerms = [PERMISSIONS.API_KEY_MANAGE];
        const resApiKeyMgr = await fetch(
          `http://127.0.0.1:${port}/api/v1/scoped-test`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-API-Key": "ak_manager_perms_secret",
            },
            body: JSON.stringify({}),
          },
        );
        assert.equal(resApiKeyMgr.status, 200);
        assert.equal(handlerCalls, 2);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
        IntegrationRepository.prototype.findApiKeyByKeyHash =
          originalFindByKeyHash;
        IntegrationRepository.prototype.updateApiKeyLastUsed =
          originalUpdateLastUsed;
      }
    });
  });
});
