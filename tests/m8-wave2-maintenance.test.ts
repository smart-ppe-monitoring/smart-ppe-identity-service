import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { serializeMaintenancePayload } from "../src/common/services/maintenance-cache.service";
import { MaintenanceService } from "../src/modules/maintenance/maintenance.service";
import { maintenanceGuard } from "../src/middlewares/maintenance.middleware";
import { maintenanceCacheService } from "../src/common/services/maintenance-cache.service";
import { permissionCacheService } from "../src/common/services/permission-cache.service";
import { tokenRevocationService } from "../src/common/services/token-revocation.service";
import { MAINTENANCE_STATUS } from "../src/common/constants/maintenance.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";

describe("M8 Wave 2 Maintenance Hardening & canBypass", () => {
  it("serializes dynamic bypassRoles, bypassPermissions, and bypassIps for satellites", () => {
    const payload = serializeMaintenancePayload({
      id: "01950000-0000-7000-8000-000000000001",
      key: "DEFAULT",
      enabled: true,
      status: MAINTENANCE_STATUS.READ_ONLY,
      title: "Bảo trì",
      message: "Đang bảo trì hệ thống",
      startAt: new Date("2026-01-01T00:00:00.000Z"),
      estimatedEndAt: new Date("2026-01-01T01:00:00.000Z"),
      bypassRoles: ["ADMIN", " SAFETY_MANAGER ", "ADMIN"],
      bypassPermissions: ["MAINTENANCE_BYPASS"],
      bypassIps: ["10.0.0.0/8", " 127.0.0.1 "],
      createdAt: new Date(),
      updatedAt: new Date(),
    } as any);

    assert.equal(payload.status, "READ_ONLY");
    assert.deepEqual(payload.bypassRoles, ["ADMIN", "SAFETY_MANAGER"]);
    assert.deepEqual(payload.bypassPermissions, ["MAINTENANCE_BYPASS"]);
    assert.deepEqual(payload.bypassIps, ["10.0.0.0/8", "127.0.0.1"]);
  });

  it("computes canBypass accurately for IP whitelist, active bypass role, and revoked token", async () => {
    const config = {
      id: "01950000-0000-7000-8000-000000000001",
      key: "DEFAULT",
      enabled: true,
      status: MAINTENANCE_STATUS.MAINTENANCE,
      title: "Bảo trì",
      message: "Đang bảo trì hệ thống",
      startAt: null,
      estimatedEndAt: null,
      bypassRoles: ["ADMIN", "SAFETY_MANAGER"],
      bypassPermissions: ["MAINTENANCE_BYPASS"],
      bypassIps: ["10.99.0.0/16"],
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const fakeCache = {
      getConfig: async () => config,
    };
    const fakeRepo = {} as any;
    const service = new MaintenanceService(fakeRepo, fakeCache as any);

    const origGetUserState = permissionCacheService.getUserState;
    const origGetRolePermissions = permissionCacheService.getRolePermissions;
    const origIsTokenRevoked = tokenRevocationService.isTokenRevoked;

    try {
      // 1. Whitelisted IP bypasses even without user
      const ipStatus = await service.getPublicStatus({
        clientIp: "::ffff:10.99.4.5",
      });
      assert.equal(ipStatus.canBypass, true);

      // 2. Non-whitelisted IP without user cannot bypass
      const anonStatus = await service.getPublicStatus({
        clientIp: "203.0.113.10",
      });
      assert.equal(anonStatus.canBypass, false);

      // 3. Active non-revoked SAFETY_MANAGER can bypass via dynamic bypassRoles
      (permissionCacheService as any).getUserState = async () => ({
        userId: "u-mgr",
        isActive: true,
        deletedAt: null,
        roleId: "r-mgr",
        roleName: "SAFETY_MANAGER",
      });
      (permissionCacheService as any).getRolePermissions = async () =>
        new Set<string>([]);
      (tokenRevocationService as any).isTokenRevoked = async () => false;

      const mgrStatus = await service.getPublicStatus({
        clientIp: "203.0.113.10",
        user: { id: "u-mgr", role: "SAFETY_MANAGER", roleId: "r-mgr", iat: 1000 },
      });
      assert.equal(mgrStatus.canBypass, true);

      // 4. Revoked token must NOT receive canBypass=true
      (tokenRevocationService as any).isTokenRevoked = async () => true;
      const revokedStatus = await service.getPublicStatus({
        clientIp: "203.0.113.10",
        user: { id: "u-mgr", role: "SAFETY_MANAGER", roleId: "r-mgr", iat: 900 },
      });
      assert.equal(revokedStatus.canBypass, false);
    } finally {
      (permissionCacheService as any).getUserState = origGetUserState;
      (permissionCacheService as any).getRolePermissions = origGetRolePermissions;
      (tokenRevocationService as any).isTokenRevoked = origIsTokenRevoked;
    }
  });

  it("blocks ADMIN request in maintenanceGuard when token has been revoked", async () => {
    const origGetConfig = maintenanceCacheService.getConfig;
    const origGetUserState = permissionCacheService.getUserState;
    const origIsTokenRevoked = tokenRevocationService.isTokenRevoked;

    try {
      (maintenanceCacheService as any).getConfig = async () => ({
        enabled: true,
        status: MAINTENANCE_STATUS.MAINTENANCE,
        title: "Bảo trì",
        message: "Đang bảo trì hệ thống",
        startAt: null,
        estimatedEndAt: null,
        bypassRoles: ["ADMIN"],
        bypassPermissions: ["MAINTENANCE_BYPASS"],
        bypassIps: [],
      });
      (permissionCacheService as any).getUserState = async () => ({
        userId: "u-admin",
        isActive: true,
        deletedAt: null,
        roleId: "r-admin",
        roleName: "ADMIN",
      });
      (tokenRevocationService as any).isTokenRevoked = async () => true;

      const guard = maintenanceGuard();
      const req: any = {
        originalUrl: "/api/v1/system-configs",
        ip: "203.0.113.5",
        user: {
          id: "u-admin",
          role: "ADMIN",
          roleId: "r-admin",
          iat: 500,
        },
      };

      let errCaught: any;
      await guard(req, {} as any, (err?: any) => {
        errCaught = err;
      });

      assert.equal(errCaught?.statusCode, 503);
      assert.equal(errCaught?.code, ERROR_CODE.SYSTEM_MAINTENANCE);
    } finally {
      (maintenanceCacheService as any).getConfig = origGetConfig;
      (permissionCacheService as any).getUserState = origGetUserState;
      (tokenRevocationService as any).isTokenRevoked = origIsTokenRevoked;
    }
  });
});

