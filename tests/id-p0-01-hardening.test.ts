import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createRequireGatewayOrigin } from "../src/middlewares/request-id.middleware";
import { UserService } from "../src/modules/users/user.service";
import { permissionCacheService } from "../src/common/services/permission-cache.service";
import { ROLES } from "../src/common/constants/role.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";

describe("ID-P0-01 Security Hardening", () => {
  describe("requireGatewayOrigin query-string bypass prevention", () => {
    const trustedSecret = "test_traefik_internal_secret_id_p0_01";
    const middleware = createRequireGatewayOrigin(trustedSecret);

    it("rejects private routes carrying exempted substrings in query params", () => {
      const bypassAttempts = [
        { path: "/api/v1/users", originalUrl: "/api/v1/users?x=security.txt" },
        { path: "/api/v1/users", originalUrl: "/api/v1/users?next=/.well-known/jwks.json" },
        { path: "/api/v1/auth/login", originalUrl: "/api/v1/auth/login?foo=/health" },
        { path: "/api/v1/roles", originalUrl: "/api/v1/roles?redirect=/api/docs" },
      ];

      for (const reqShape of bypassAttempts) {
        let errorThrown: any = null;
        middleware({ headers: {}, ...reqShape } as any, {} as any, (err?: any) => {
          errorThrown = err || null;
        });
        assert.ok(errorThrown, `Must block ${reqShape.originalUrl}`);
        assert.equal(errorThrown.statusCode, 403);
        assert.equal(errorThrown.code, ERROR_CODE.GATEWAY_REQUIRED);
      }
    });

    it("allows exact public/health/jwks/security.txt paths even with benign query params", () => {
      const validPaths = [
        { path: "/.well-known/jwks.json", originalUrl: "/.well-known/jwks.json" },
        { path: "/api/v1/.well-known/jwks.json", originalUrl: "/api/v1/.well-known/jwks.json" },
        { path: "/api/v1/.well-known/security.txt", originalUrl: "/api/v1/.well-known/security.txt" },
        { path: "/api/v1/health", originalUrl: "/api/v1/health?probe=1" },
      ];

      for (const reqShape of validPaths) {
        let errorThrown: any = null;
        let nextCalled = false;
        middleware({ headers: {}, ...reqShape } as any, {} as any, (err?: any) => {
          errorThrown = err || null;
          nextCalled = true;
        });
        assert.equal(nextCalled, true);
        assert.equal(errorThrown, null, `Must allow ${reqShape.originalUrl}`);
      }
    });
  });

  describe("UserService.isAdministrativeUser & vertical hierarchy enforcement", () => {
    it("treats ONLY ROLES.ADMIN as administrative user, even when custom role holds USER_ROLE_ASSIGN & ROLE_PERMISSION_ASSIGN", async () => {
      permissionCacheService.clear();

      const adminRoleId = "11111111-1111-7000-8000-111111111111";
      const customDelegatedRoleId = "22222222-2222-7000-8000-222222222222";
      const adminUserId = "aaaaaaaa-aaaa-7000-8000-aaaaaaaaaaaa";
      const delegatedUserId = "bbbbbbbb-bbbb-7000-8000-bbbbbbbbbbbb";

      (permissionCacheService as any).cache.set(customDelegatedRoleId, {
        permissions: new Set([
          PERMISSIONS.USER_ROLE_ASSIGN,
          PERMISSIONS.ROLE_PERMISSION_ASSIGN,
        ]),
        expiresAt: Date.now() + 600000,
      });

      const adminUser = {
        id: adminUserId,
        email: "admin@example.com",
        roleId: adminRoleId,
        role: { id: adminRoleId, name: ROLES.ADMIN },
        isActive: true,
        deletedAt: null,
        emailVerifiedAt: new Date(),
      };

      const delegatedNonAdmin = {
        id: delegatedUserId,
        email: "operator@example.com",
        roleId: customDelegatedRoleId,
        role: { id: customDelegatedRoleId, name: ROLES.SAFETY_OFFICER },
        isActive: true,
        deletedAt: null,
        emailVerifiedAt: new Date(),
      };

      const mockRepo: any = {
        findById: async (id: string) => {
          if (id === adminUserId) return adminUser;
          if (id === delegatedUserId) return delegatedNonAdmin;
          return null;
        },
        findByEmail: async () => null,
        findRoleById: async (roleId: string) => {
          if (roleId === adminRoleId) return { id: adminRoleId, name: ROLES.ADMIN };
          if (roleId === customDelegatedRoleId) return { id: customDelegatedRoleId, name: ROLES.SAFETY_OFFICER };
          return null;
        },
        findSessionById: async () => null,
        findDeviceById: async () => null,
      };

      const service = new UserService(mockRepo, {} as any, {} as any);

      assert.equal(await service.isAdministrativeUser(delegatedNonAdmin), false);
      assert.equal(await service.isAdministrativeUser(adminUser), true);

      // Creating an ADMIN user as delegated non-admin must be rejected
      await assert.rejects(
        () =>
          service.create(
            {
              email: "newadmin@example.com",
              password: "Password@123",
              roleId: adminRoleId,
              fullName: "New Admin",
            } as any,
            delegatedUserId,
          ),
        (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );

      // Updating, soft-deleting, resetting password, revoking sessions, or deleting devices of an ADMIN must be rejected
      await assert.rejects(
        () => service.update(adminUserId, { fullName: "Tampered" }, delegatedUserId),
        (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () => service.softDelete(adminUserId, delegatedUserId),
        (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () => service.adminResetPassword(adminUserId, { mustChangePassword: true }, delegatedUserId),
        (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () => service.revokeUserSession(adminUserId, "sess-1", delegatedUserId),
        (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () => service.revokeAllUserSessions(adminUserId, delegatedUserId),
        (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () => service.deleteUserDevice(adminUserId, "dev-1", delegatedUserId),
        (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
      await assert.rejects(
        () => service.assignSites(adminUserId, ["site-1"], delegatedUserId),
        (err: any) => err.statusCode === 403 && err.code === ERROR_CODE.FORBIDDEN,
      );
    });
  });
});
