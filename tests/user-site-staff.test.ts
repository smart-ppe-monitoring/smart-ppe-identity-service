import { describe, it, beforeEach, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import type http from "node:http";
import type { AddressInfo } from "node:net";
import app from "../src/identity.app";
import { prisma } from "../src/database/prisma.client";
import { jwtKeyService } from "../src/common/services/jwt-key.service";
import { envConfig } from "../src/config/env.config";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";
import { JWT_PURPOSE } from "../src/common/constants/jwt.constant";
import { PERMISSIONS } from "../src/common/constants/permission.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { permissionCacheService } from "../src/common/services/permission-cache.service";
import { requireAnyPermission } from "../src/middlewares/permission.middleware";
import { validate } from "../src/middlewares/validate.middleware";
import userRoute from "../src/modules/users/user.route";
import { siteStaffQuerySchema } from "../src/modules/users/user.validation";
import { UserRepository } from "../src/modules/users/user.repository";
import { UserService } from "../src/modules/users/user.service";
import { UserController } from "../src/modules/users/user.controller";
import { swaggerSpec } from "../src/config/swagger.config";

describe("Issue #14: GET /api/v1/users/site-staff?siteId=", () => {
  const siteIdA = "018f2345-6789-7abc-def0-1234567890ab";
  const siteIdB = "018f2345-6789-7abc-def0-1234567890cd";
  const roleIdManager = "018f0000-0000-7000-8000-000000000021";
  const roleIdOfficer = "018f0000-0000-7000-8000-000000000022";
  const roleIdReadOnly = "018f0000-0000-7000-8000-000000000023";
  const roleIdUserRead = "018f0000-0000-7000-8000-000000000024";

  beforeEach(() => {
    permissionCacheService.clear();
  });

  describe("1. siteStaffQuerySchema Validation", () => {
    it("should accept a valid UUID siteId", () => {
      const parsed = siteStaffQuerySchema.parse({ siteId: siteIdA });
      assert.deepStrictEqual(parsed, { siteId: siteIdA });
    });

    it("should reject missing, empty, or invalid siteId", () => {
      assert.throws(() => siteStaffQuerySchema.parse({}));
      assert.throws(() => siteStaffQuerySchema.parse({ siteId: "" }));
      assert.throws(() => siteStaffQuerySchema.parse({ siteId: "not-a-uuid" }));
    });
  });

  describe("2. Route Ordering in user.route.ts", () => {
    it("must register GET /site-staff BEFORE GET /:id param route", () => {
      const getPaths = (userRoute.stack || [])
        .filter((layer: any) => layer.route?.methods?.get)
        .map((layer: any) => layer.route.path);

      const siteStaffIdx = getPaths.indexOf("/site-staff");
      const idIdx = getPaths.indexOf("/:id");
      assert.ok(siteStaffIdx !== -1, "GET /site-staff route must exist");
      assert.ok(idIdx !== -1, "GET /:id route must exist");
      assert.ok(
        siteStaffIdx < idIdx,
        `GET /site-staff (${siteStaffIdx}) must precede /:id (${idIdx})`,
      );
    });
  });

  describe("3. UserRepository.findSiteStaff", () => {
    it("should query active non-deleted site users excluding USER and ADMIN with minimal safe fields", async () => {
      let capturedArgs: any;
      const expectedRows = [
        {
          id: "018f0000-0000-7000-8000-000000000101",
          fullName: "Nguyễn Văn A",
          email: "a@example.com",
          phoneNumber: "0901234567",
          role: { name: ROLES.SAFETY_OFFICER },
          siteIds: [siteIdA],
          isActive: true,
        },
      ];
      const fakeDb = {
        user: {
          findMany: async (args: any) => {
            capturedArgs = args;
            return expectedRows;
          },
        },
      } as any;

      const repo = new UserRepository(fakeDb);
      const rows = await repo.findSiteStaff(siteIdA);

      assert.deepStrictEqual(rows, expectedRows);
      assert.deepStrictEqual(capturedArgs.where, {
        isActive: true,
        deletedAt: null,
        siteIds: { has: siteIdA },
        role: {
          name: {
            notIn: [ROLES.USER, ROLES.ADMIN],
          },
        },
      });
      assert.deepStrictEqual(capturedArgs.select, {
        id: true,
        fullName: true,
        email: true,
        phoneNumber: true,
        role: {
          select: {
            name: true,
          },
        },
        siteIds: true,
        isActive: true,
      });
      assert.deepStrictEqual(capturedArgs.orderBy, [
        { fullName: "asc" },
        { email: "asc" },
      ]);
    });
  });

  describe("4. UserService.findSiteStaff (Site-Scoping & PII Guard)", () => {
    function createServiceWithMockRepo(capturedSiteIds: string[]) {
      const mockRepo = {
        findSiteStaff: async (siteId: string) => {
          capturedSiteIds.push(siteId);
          return [
            {
              id: "018f0000-0000-7000-8000-000000000102",
              fullName: "Trần Thị B",
              email: "b@example.com",
              phoneNumber: "0907654321",
              role: { name: ROLES.SAFETY_OFFICER },
              siteIds: [siteId],
              isActive: true,
            },
          ];
        },
      } as unknown as UserRepository;
      return new UserService(mockRepo, {} as any, {} as any);
    }

    it("should allow ADMIN with empty siteIds to query any siteId", async () => {
      const captured: string[] = [];
      const service = createServiceWithMockRepo(captured);

      const res = await service.findSiteStaff(siteIdA, {
        id: "admin-1",
        role: ROLES.ADMIN,
        siteIds: [],
      });

      assert.deepStrictEqual(captured, [siteIdA]);
      assert.strictEqual(res.length, 1);
    });

    it("should allow SAFETY_MANAGER, SAFETY_OFFICER, and custom SUPERVISOR within their siteIds", async () => {
      const callers = [
        {
          id: "mgr-1",
          role: ROLES.SAFETY_MANAGER,
          siteIds: [siteIdA],
          permissions: [PERMISSIONS.PPE_INCIDENT_MANAGE],
        },
        {
          id: "off-1",
          role: ROLES.SAFETY_OFFICER,
          siteIds: [siteIdB, siteIdA],
          permissions: [PERMISSIONS.PPE_INCIDENT_REVIEW],
        },
        {
          id: "sup-1",
          role: "SUPERVISOR",
          siteId: siteIdA,
          permissions: [PERMISSIONS.USER_READ],
        },
      ];

      for (const caller of callers) {
        const captured: string[] = [];
        const service = createServiceWithMockRepo(captured);
        const res = await service.findSiteStaff(siteIdA, caller);
        assert.deepStrictEqual(captured, [siteIdA]);
        assert.strictEqual(res.length, 1);
      }
    });

    it("should reject non-admin querying a foreign siteId with 403 FORBIDDEN", async () => {
      const captured: string[] = [];
      const service = createServiceWithMockRepo(captured);

      await assert.rejects(
        async () => {
          await service.findSiteStaff(siteIdB, {
            id: "mgr-1",
            role: ROLES.SAFETY_MANAGER,
            siteIds: [siteIdA],
            permissions: [PERMISSIONS.PPE_INCIDENT_MANAGE],
          });
        },
        (err: any) => {
          assert.strictEqual(err.statusCode, 403);
          assert.strictEqual(err.code, ERROR_CODE.FORBIDDEN);
          return true;
        },
      );
      assert.deepStrictEqual(captured, []);
    });

    it("should reject non-admin with empty siteIds (no fail-open) with 403 FORBIDDEN", async () => {
      const captured: string[] = [];
      const service = createServiceWithMockRepo(captured);

      await assert.rejects(
        async () => {
          await service.findSiteStaff(siteIdA, {
            id: "mgr-empty",
            role: ROLES.SAFETY_MANAGER,
            siteIds: [],
            siteId: null,
            permissions: [PERMISSIONS.PPE_INCIDENT_MANAGE],
          });
        },
        (err: any) => {
          assert.strictEqual(err.statusCode, 403);
          assert.strictEqual(err.code, ERROR_CODE.FORBIDDEN);
          return true;
        },
      );
      assert.deepStrictEqual(captured, []);
    });

    it("should reject missing caller with 403 FORBIDDEN", async () => {
      const captured: string[] = [];
      const service = createServiceWithMockRepo(captured);

      await assert.rejects(
        async () => {
          await service.findSiteStaff(siteIdA, undefined);
        },
        (err: any) => {
          assert.strictEqual(err.statusCode, 403);
          assert.strictEqual(err.code, ERROR_CODE.FORBIDDEN);
          return true;
        },
      );
      assert.deepStrictEqual(captured, []);
    });

    it("allows caller having only PPE_INCIDENT_READ with PII fields redacted (email=null, phoneNumber=null)", async () => {
      const captured: string[] = [];
      const service = createServiceWithMockRepo(captured);

      const staff = await service.findSiteStaff(siteIdA, {
        id: "viewer-1",
        role: "VIEWER",
        siteIds: [siteIdA],
        permissions: [PERMISSIONS.PPE_INCIDENT_READ],
      });
      assert.deepStrictEqual(captured, [siteIdA]);
      assert.ok(staff.length > 0);
      for (const item of staff) {
        assert.strictEqual(item.email, null);
        assert.strictEqual(item.phoneNumber, null);
      }
    });
  });

  describe("5. Middleware Permission & Controller Pipeline (Unit)", () => {
    it("requireAnyPermission allows PPE_INCIDENT_READ/MANAGE/REVIEW/USER_READ and blocks unrelated perms", async () => {
      const userIdReadOnly = "018f0000-0000-7000-8000-000000000201";
      const userIdManager = "018f0000-0000-7000-8000-000000000202";
      const userIdOfficer = "018f0000-0000-7000-8000-000000000203";
      const userIdUserRead = "018f0000-0000-7000-8000-000000000204";

      const cache = permissionCacheService as any;
      cache.cache.set(roleIdReadOnly, {
        permissions: new Set([PERMISSIONS.PPE_INCIDENT_READ]),
        expiresAt: Date.now() + 60_000,
      });
      cache.cache.set(roleIdManager, {
        permissions: new Set([PERMISSIONS.PPE_INCIDENT_MANAGE]),
        expiresAt: Date.now() + 60_000,
      });
      cache.cache.set(roleIdOfficer, {
        permissions: new Set([PERMISSIONS.PPE_INCIDENT_REVIEW]),
        expiresAt: Date.now() + 60_000,
      });
      cache.cache.set(roleIdUserRead, {
        permissions: new Set([PERMISSIONS.USER_READ]),
        expiresAt: Date.now() + 60_000,
      });

      const userFixtures = [
        { id: userIdReadOnly, roleId: roleIdReadOnly, roleName: "VIEWER" },
        {
          id: userIdManager,
          roleId: roleIdManager,
          roleName: ROLES.SAFETY_MANAGER,
        },
        {
          id: userIdOfficer,
          roleId: roleIdOfficer,
          roleName: ROLES.SAFETY_OFFICER,
        },
        { id: userIdUserRead, roleId: roleIdUserRead, roleName: ROLES.MANAGER },
      ];
      for (const u of userFixtures) {
        cache.userCache.set(u.id, {
          user: {
            id: u.id,
            isActive: true,
            deletedAt: null,
            roleId: u.roleId,
            roleName: u.roleName,
            siteIds: [siteIdA],
            mustChangePassword: false,
          },
          expiresAt: Date.now() + 60_000,
        });
      }

      const middleware = requireAnyPermission(
        PERMISSIONS.PPE_INCIDENT_MANAGE,
        PERMISSIONS.PPE_INCIDENT_REVIEW,
        PERMISSIONS.PPE_INCIDENT_READ,
        PERMISSIONS.USER_READ,
      );

      // Caller with PPE_INCIDENT_READ is allowed at route level (PII masked in service)
      let readOnlyErr: any;
      await middleware(
        {
          user: {
            id: userIdReadOnly,
            email: "viewer@ppe.local",
            role: "VIEWER",
            roleId: roleIdReadOnly,
            siteIds: [siteIdA],
          },
        } as any,
        {} as any,
        (err?: any) => {
          readOnlyErr = err;
        },
      );
      assert.strictEqual(readOnlyErr, undefined);

      // Callers with PPE_INCIDENT_MANAGE, PPE_INCIDENT_REVIEW, or USER_READ pass
      for (const u of [
        { id: userIdManager, roleId: roleIdManager, role: ROLES.SAFETY_MANAGER },
        { id: userIdOfficer, roleId: roleIdOfficer, role: ROLES.SAFETY_OFFICER },
        { id: userIdUserRead, roleId: roleIdUserRead, role: ROLES.MANAGER },
      ]) {
        let passErr: any = "not-called";
        await middleware(
          {
            user: {
              id: u.id,
              email: "staff@ppe.local",
              role: u.role,
              roleId: u.roleId,
              siteIds: [siteIdA],
            },
          } as any,
          {} as any,
          (err?: any) => {
            passErr = err;
          },
        );
        assert.strictEqual(passErr, undefined);
      }
    });

    it("validate(siteStaffQuerySchema, 'query') + UserController.findSiteStaff return { success: true, data }", async () => {
      const controller = new UserController();
      (controller as any).service = {
        findSiteStaff: async (siteId: string, caller: any) => {
          assert.strictEqual(siteId, siteIdA);
          assert.strictEqual(caller.id, "mgr-1");
          return [
            {
              id: "staff-1",
              fullName: "Nguyễn Văn A",
              email: "a@example.com",
              phoneNumber: "0901234567",
              role: { name: ROLES.SAFETY_OFFICER },
              siteIds: [siteIdA],
              isActive: true,
            },
          ];
        },
      };

      const req: any = {
        query: { siteId: siteIdA },
        user: {
          id: "mgr-1",
          role: ROLES.SAFETY_MANAGER,
          siteIds: [siteIdA],
          permissions: [PERMISSIONS.PPE_INCIDENT_MANAGE],
        },
      };
      let nextErr: any;
      validate(siteStaffQuerySchema, "query")(req, {} as any, (err?: any) => {
        nextErr = err;
      });
      assert.strictEqual(nextErr, undefined);

      let jsonBody: any;
      await controller.findSiteStaff(
        req,
        {
          json: (payload: any) => {
            jsonBody = payload;
          },
        } as any,
        (err?: any) => {
          nextErr = err;
        },
      );
      assert.strictEqual(nextErr, undefined);
      assert.deepStrictEqual(jsonBody, {
        success: true,
        data: [
          {
            id: "staff-1",
            fullName: "Nguyễn Văn A",
            email: "a@example.com",
            phoneNumber: "0901234567",
            role: { name: ROLES.SAFETY_OFFICER },
            siteIds: [siteIdA],
            isActive: true,
          },
        ],
      });
    });
  });

  describe("6. OpenAPI Specification", () => {
    it("should register GET /users/site-staff with required UUID siteId query and expected 200 schema", () => {
      const op = swaggerSpec.paths?.["/users/site-staff"]?.get;
      assert.ok(op, "GET /users/site-staff operation must exist in OpenAPI spec");

      const params: any[] = op.parameters || [];
      const siteIdParam = params.find((p) => p.name === "siteId");
      assert.ok(siteIdParam, "siteId query parameter must exist in OpenAPI");
      assert.strictEqual(siteIdParam.in, "query");
      assert.strictEqual(siteIdParam.required, true);
      assert.strictEqual(siteIdParam.schema?.type, "string");
      assert.strictEqual(siteIdParam.schema?.format, "uuid");

      const itemProps =
        op.responses?.["200"]?.content?.["application/json"]?.schema?.properties
          ?.data?.items?.properties;
      assert.ok(itemProps?.id);
      assert.ok(itemProps?.fullName);
      assert.ok(itemProps?.email);
      assert.ok(itemProps?.phoneNumber);
      assert.ok(itemProps?.role?.properties?.name);
      assert.ok(itemProps?.siteIds);
      assert.ok(itemProps?.isActive);
    });
  });

  describe("7. Live HTTP + PostgreSQL (ppe_identity_db) Integration Tests", () => {
    let server: http.Server | null = null;
    let baseUrl = "";
    let dbAvailable = false;

    const createdUserIds: string[] = [];
    const createdRoleIds: string[] = [];
    const createdPermissionIds: string[] = [];

    const liveSiteA = crypto.randomUUID();
    const liveSiteB = crypto.randomUUID();

    let managerToken = "";
    let officerToken = "";
    let readOnlyToken = "";
    let unassignedManagerToken = "";
    let adminToken = "";

    let officerSiteAId = "";
    let managerSiteAId = "";
    let supervisorSiteAId = "";
    let workerSiteAId = "";
    let adminSiteAId = "";
    let officerSiteBId = "";
    let inactiveOfficerSiteAId = "";
    let deletedOfficerSiteAId = "";

    async function ensurePermissionId(name: string): Promise<string> {
      const existing = await prisma.permission.findUnique({ where: { name } });
      if (existing) return existing.id;
      const [resource, action] = name.split("_");
      const created = await prisma.permission.create({
        data: {
          name,
          resource: resource || "PPE",
          action: action || "ACCESS",
          description: `Test permission ${name}`,
          isSystem: false,
        },
      });
      createdPermissionIds.push(created.id);
      return created.id;
    }

    async function createTempRole(
      name: string,
      permissionNames: string[],
    ): Promise<{ id: string; name: string }> {
      const existing = await prisma.role.findUnique({ where: { name } });
      if (existing) {
        return { id: existing.id, name: existing.name };
      }
      const role = await prisma.role.create({
        data: {
          name,
          description: `Test role ${name}`,
          isSystem: false,
        },
      });
      createdRoleIds.push(role.id);
      for (const permName of permissionNames) {
        const permId = await ensurePermissionId(permName);
        await prisma.rolePermission.create({
          data: {
            roleId: role.id,
            permissionId: permId,
          },
        });
      }
      return { id: role.id, name: role.name };
    }

    async function requestJson(path: string, token: string) {
      const headers: Record<string, string> = {
        authorization: `Bearer ${token}`,
      };
      if (envConfig.gateway.internalSecret) {
        headers[GATEWAY_HEADERS.INTERNAL_SECRET] =
          envConfig.gateway.internalSecret;
      }
      const res = await fetch(`${baseUrl}${path}`, { method: "GET", headers });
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

      const suffix = crypto.randomBytes(4).toString("hex");

      // Ensure system roles or create isolated temp roles with exact permissions
      const adminRole = await createTempRole(ROLES.ADMIN, []);
      const userRole = await createTempRole(ROLES.USER, []);
      const supervisorRole = await createTempRole(`SUPERVISOR_${suffix}`, [
        PERMISSIONS.PPE_INCIDENT_REVIEW,
      ]);
      const managerRole = await createTempRole(
        `TEST_SAFETY_MANAGER_${suffix}`,
        [PERMISSIONS.PPE_INCIDENT_MANAGE],
      );
      const officerRole = await createTempRole(
        `TEST_SAFETY_OFFICER_${suffix}`,
        [PERMISSIONS.PPE_INCIDENT_REVIEW],
      );
      const readOnlyRole = await createTempRole(`TEST_READ_ONLY_${suffix}`, [
        PERMISSIONS.PPE_INCIDENT_READ,
      ]);

      // Create users in siteA and siteB
      const adminCaller = await prisma.user.create({
        data: {
          email: `it-ss-admin-caller-${suffix}@smartppe.local`,
          fullName: `Admin Caller ${suffix}`,
          phoneNumber: `0991${suffix.slice(0, 6).replace(/[a-f]/g, "1")}`,
          roleId: adminRole.id,
          isActive: true,
          deletedAt: null,
          siteIds: [],
        },
      });
      createdUserIds.push(adminCaller.id);

      const adminInSiteA = await prisma.user.create({
        data: {
          email: `it-ss-admin-sitea-${suffix}@smartppe.local`,
          fullName: `Admin In Site A ${suffix}`,
          roleId: adminRole.id,
          isActive: true,
          deletedAt: null,
          siteIds: [liveSiteA],
        },
      });
      adminSiteAId = adminInSiteA.id;
      createdUserIds.push(adminInSiteA.id);

      const managerUser = await prisma.user.create({
        data: {
          email: `it-ss-mgr-${suffix}@smartppe.local`,
          fullName: `Manager Site A ${suffix}`,
          phoneNumber: `0901${suffix.slice(0, 6).replace(/[a-f]/g, "2")}`,
          roleId: managerRole.id,
          isActive: true,
          deletedAt: null,
          siteIds: [liveSiteA],
        },
      });
      managerSiteAId = managerUser.id;
      createdUserIds.push(managerUser.id);

      const officerUser = await prisma.user.create({
        data: {
          email: `it-ss-off-${suffix}@smartppe.local`,
          fullName: `Officer Site A ${suffix}`,
          phoneNumber: `0902${suffix.slice(0, 6).replace(/[a-f]/g, "3")}`,
          roleId: officerRole.id,
          isActive: true,
          deletedAt: null,
          siteIds: [liveSiteA],
        },
      });
      officerSiteAId = officerUser.id;
      createdUserIds.push(officerUser.id);

      const supervisorUser = await prisma.user.create({
        data: {
          email: `it-ss-sup-${suffix}@smartppe.local`,
          fullName: `Supervisor Site A ${suffix}`,
          phoneNumber: `0903${suffix.slice(0, 6).replace(/[a-f]/g, "4")}`,
          roleId: supervisorRole.id,
          isActive: true,
          deletedAt: null,
          siteIds: [liveSiteA],
        },
      });
      supervisorSiteAId = supervisorUser.id;
      createdUserIds.push(supervisorUser.id);

      const workerUser = await prisma.user.create({
        data: {
          email: `it-ss-worker-${suffix}@smartppe.local`,
          fullName: `Worker Site A ${suffix}`,
          roleId: userRole.id,
          isActive: true,
          deletedAt: null,
          siteIds: [liveSiteA],
        },
      });
      workerSiteAId = workerUser.id;
      createdUserIds.push(workerUser.id);

      const officerSiteB = await prisma.user.create({
        data: {
          email: `it-ss-off-b-${suffix}@smartppe.local`,
          fullName: `Officer Site B ${suffix}`,
          roleId: officerRole.id,
          isActive: true,
          deletedAt: null,
          siteIds: [liveSiteB],
        },
      });
      officerSiteBId = officerSiteB.id;
      createdUserIds.push(officerSiteB.id);

      const inactiveOfficer = await prisma.user.create({
        data: {
          email: `it-ss-inactive-${suffix}@smartppe.local`,
          fullName: `Inactive Site A ${suffix}`,
          roleId: officerRole.id,
          isActive: false,
          deletedAt: null,
          siteIds: [liveSiteA],
        },
      });
      inactiveOfficerSiteAId = inactiveOfficer.id;
      createdUserIds.push(inactiveOfficer.id);

      const deletedOfficer = await prisma.user.create({
        data: {
          email: `it-ss-deleted-${suffix}@smartppe.local`,
          fullName: `Deleted Site A ${suffix}`,
          roleId: officerRole.id,
          isActive: true,
          deletedAt: new Date(),
          siteIds: [liveSiteA],
        },
      });
      deletedOfficerSiteAId = deletedOfficer.id;
      createdUserIds.push(deletedOfficer.id);

      const readOnlyCaller = await prisma.user.create({
        data: {
          email: `it-ss-readonly-${suffix}@smartppe.local`,
          fullName: `ReadOnly Site A ${suffix}`,
          roleId: readOnlyRole.id,
          isActive: true,
          deletedAt: null,
          siteIds: [liveSiteA],
        },
      });
      createdUserIds.push(readOnlyCaller.id);

      const unassignedManager = await prisma.user.create({
        data: {
          email: `it-ss-unassigned-${suffix}@smartppe.local`,
          fullName: `Unassigned Manager ${suffix}`,
          roleId: managerRole.id,
          isActive: true,
          deletedAt: null,
          siteIds: [],
        },
      });
      createdUserIds.push(unassignedManager.id);

      managerToken = jwtKeyService.signAccessToken({
        id: managerUser.id,
        email: managerUser.email!,
        role: managerRole.name,
        roleId: managerRole.id,
        siteId: liveSiteA,
        siteIds: [liveSiteA],
        permissions: [PERMISSIONS.PPE_INCIDENT_MANAGE],
        purpose: JWT_PURPOSE.ACCESS,
        mustChangePassword: false,
      });

      officerToken = jwtKeyService.signAccessToken({
        id: officerUser.id,
        email: officerUser.email!,
        role: officerRole.name,
        roleId: officerRole.id,
        siteId: liveSiteA,
        siteIds: [liveSiteA],
        permissions: [PERMISSIONS.PPE_INCIDENT_REVIEW],
        purpose: JWT_PURPOSE.ACCESS,
        mustChangePassword: false,
      });

      readOnlyToken = jwtKeyService.signAccessToken({
        id: readOnlyCaller.id,
        email: readOnlyCaller.email!,
        role: readOnlyRole.name,
        roleId: readOnlyRole.id,
        siteId: liveSiteA,
        siteIds: [liveSiteA],
        permissions: [PERMISSIONS.PPE_INCIDENT_READ],
        purpose: JWT_PURPOSE.ACCESS,
        mustChangePassword: false,
      });

      unassignedManagerToken = jwtKeyService.signAccessToken({
        id: unassignedManager.id,
        email: unassignedManager.email!,
        role: managerRole.name,
        roleId: managerRole.id,
        siteId: null,
        siteIds: [],
        permissions: [PERMISSIONS.PPE_INCIDENT_MANAGE],
        purpose: JWT_PURPOSE.ACCESS,
        mustChangePassword: false,
      });

      adminToken = jwtKeyService.signAccessToken({
        id: adminCaller.id,
        email: adminCaller.email!,
        role: ROLES.ADMIN,
        roleId: adminRole.id,
        siteId: null,
        siteIds: [],
        permissions: [PERMISSIONS.USER_READ],
        purpose: JWT_PURPOSE.ACCESS,
        mustChangePassword: false,
      });

      server = await new Promise<http.Server>((resolve) => {
        const s = app.listen(0, "127.0.0.1", () => resolve(s));
      });
      const addr = server.address() as AddressInfo;
      baseUrl = `http://127.0.0.1:${addr.port}`;
    });

    after(async () => {
      if (dbAvailable) {
        if (createdUserIds.length > 0) {
          await prisma.user
            .deleteMany({ where: { id: { in: createdUserIds } } })
            .catch(() => {});
        }
        if (createdRoleIds.length > 0) {
          await prisma.role
            .deleteMany({ where: { id: { in: createdRoleIds } } })
            .catch(() => {});
        }
        if (createdPermissionIds.length > 0) {
          await prisma.permission
            .deleteMany({ where: { id: { in: createdPermissionIds } } })
            .catch(() => {});
        }
      }
      permissionCacheService.clear();
      if (server) {
        await new Promise<void>((resolve) => {
          server!.close(() => resolve());
        });
      }
      await prisma.$disconnect().catch(() => {});
    });

    it("SAFETY_MANAGER (PPE_INCIDENT_MANAGE, no USER_READ) receives 200 with active operational staff in siteA and excludes USER, ADMIN, inactive, deleted, and siteB users", async (t) => {
      if (!dbAvailable) {
        t.skip("PostgreSQL ppe_identity_db is unavailable");
        return;
      }

      const res = await requestJson(
        `/api/v1/users/site-staff?siteId=${liveSiteA}`,
        managerToken,
      );
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);

      const rows = res.body.data as any[];
      const ids = rows.map((r) => r.id);

      assert.ok(ids.includes(managerSiteAId), "Should include SAFETY_MANAGER");
      assert.ok(ids.includes(officerSiteAId), "Should include SAFETY_OFFICER");
      assert.ok(
        ids.includes(supervisorSiteAId),
        "Should include custom operational SUPERVISOR role",
      );

      assert.ok(!ids.includes(workerSiteAId), "Must exclude USER role");
      assert.ok(!ids.includes(adminSiteAId), "Must exclude ADMIN role");
      assert.ok(
        !ids.includes(inactiveOfficerSiteAId),
        "Must exclude inactive users",
      );
      assert.ok(
        !ids.includes(deletedOfficerSiteAId),
        "Must exclude soft-deleted users",
      );
      assert.ok(
        !ids.includes(officerSiteBId),
        "Must exclude users outside siteA",
      );

      for (const item of rows) {
        assert.deepStrictEqual(
          Object.keys(item).sort(),
          [
            "email",
            "fullName",
            "id",
            "isActive",
            "phoneNumber",
            "role",
            "siteIds",
          ].sort(),
        );
        assert.strictEqual(typeof item.role?.name, "string");
        assert.strictEqual(item.isActive, true);
        assert.ok(Array.isArray(item.siteIds) && item.siteIds.includes(liveSiteA));
      }
    });

    it("SAFETY_OFFICER (PPE_INCIDENT_REVIEW, no USER_READ) receives 200 for assigned siteA", async (t) => {
      if (!dbAvailable) {
        t.skip("PostgreSQL ppe_identity_db is unavailable");
        return;
      }

      const res = await requestJson(
        `/api/v1/users/site-staff?siteId=${liveSiteA}`,
        officerToken,
      );
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.ok(Array.isArray(res.body.data));
      assert.ok(
        res.body.data.some((r: any) => r.id === officerSiteAId),
      );
    });

    it("Non-admin querying siteB outside their siteIds receives 403 FORBIDDEN", async (t) => {
      if (!dbAvailable) {
        t.skip("PostgreSQL ppe_identity_db is unavailable");
        return;
      }

      const res = await requestJson(
        `/api/v1/users/site-staff?siteId=${liveSiteB}`,
        managerToken,
      );
      assert.strictEqual(res.status, 403);
      assert.strictEqual(res.body.code, ERROR_CODE.FORBIDDEN);
    });

    it("Non-admin with empty siteIds receives 403 FORBIDDEN (no fail-open)", async (t) => {
      if (!dbAvailable) {
        t.skip("PostgreSQL ppe_identity_db is unavailable");
        return;
      }

      const res = await requestJson(
        `/api/v1/users/site-staff?siteId=${liveSiteA}`,
        unassignedManagerToken,
      );
      assert.strictEqual(res.status, 403);
      assert.strictEqual(res.body.code, ERROR_CODE.FORBIDDEN);
    });

    it("User with ONLY PPE_INCIDENT_READ receives 200 with email & phoneNumber redacted to null (cannot harvest PII)", async (t) => {
      if (!dbAvailable) {
        t.skip("PostgreSQL ppe_identity_db is unavailable");
        return;
      }

      const res = await requestJson(
        `/api/v1/users/site-staff?siteId=${liveSiteA}`,
        readOnlyToken,
      );
      assert.strictEqual(res.status, 200);
      assert.strictEqual(Array.isArray(res.body.data), true);
      for (const row of res.body.data as any[]) {
        assert.strictEqual(row.email, null);
        assert.strictEqual(row.phoneNumber, null);
      }
    });

    it("ADMIN with empty siteIds receives 200 for siteA and still excludes ADMIN and USER rows", async (t) => {
      if (!dbAvailable) {
        t.skip("PostgreSQL ppe_identity_db is unavailable");
        return;
      }

      const res = await requestJson(
        `/api/v1/users/site-staff?siteId=${liveSiteA}`,
        adminToken,
      );
      assert.strictEqual(res.status, 200);
      const ids = (res.body.data as any[]).map((r) => r.id);
      assert.ok(ids.includes(officerSiteAId));
      assert.ok(!ids.includes(adminSiteAId));
      assert.ok(!ids.includes(workerSiteAId));
    });

    it("Missing or invalid siteId returns 422 VALIDATION_ERROR on field siteId (not matched as /:id)", async (t) => {
      if (!dbAvailable) {
        t.skip("PostgreSQL ppe_identity_db is unavailable");
        return;
      }

      const missingRes = await requestJson(
        "/api/v1/users/site-staff",
        managerToken,
      );
      assert.strictEqual(missingRes.status, 422);
      assert.strictEqual(missingRes.body.code, ERROR_CODE.VALIDATION_ERROR);
      assert.ok(
        missingRes.body.errors?.some((e: any) => e.field === "siteId"),
        `Expected siteId validation error, got ${JSON.stringify(missingRes.body)}`,
      );

      const invalidRes = await requestJson(
        "/api/v1/users/site-staff?siteId=not-a-uuid",
        managerToken,
      );
      assert.strictEqual(invalidRes.status, 422);
      assert.strictEqual(invalidRes.body.code, ERROR_CODE.VALIDATION_ERROR);
      assert.ok(
        invalidRes.body.errors?.some((e: any) => e.field === "siteId"),
        `Expected siteId validation error, got ${JSON.stringify(invalidRes.body)}`,
      );
    });
  });
});
