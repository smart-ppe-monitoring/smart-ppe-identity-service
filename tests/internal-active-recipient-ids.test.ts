import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import express from "express";
import { prisma } from "../src/database/prisma.client";
import { envConfig } from "../src/config/env.config";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";
import { ROLES } from "../src/common/constants/role.constant";
import { maintenanceGuard } from "../src/middlewares/maintenance.middleware";
import { maintenanceCacheService } from "../src/common/services/maintenance-cache.service";
import { errorMiddleware } from "../src/middlewares/error.middleware";
import userRouter from "../src/modules/users/user.route";
import { UserRepository } from "../src/modules/users/user.repository";

async function invokeApp(
  app: express.Express,
  path: string,
  headers: Record<string, string> = {},
): Promise<{ status: number; body: any }> {
  const server = await new Promise<import("node:http").Server>((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  try {
    const addr = server.address() as import("node:net").AddressInfo;
    const res = await fetch(`http://127.0.0.1:${addr.port}${path}`, { headers });
    const body = await res.json();
    return { status: res.status, body };
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve())),
    );
  }
}

describe("M2M GET /api/v1/users/internal/active-recipient-ids", () => {
  it("enforces requireInternalServiceToken (401/403), Zod query validation (422), and exempts /users/internal/* in maintenanceGuard", async () => {
    const originalToken = envConfig.internalService.token;
    const originalGetConfig = maintenanceCacheService.getConfig;
    (envConfig.internalService as any).token = "m2m-test-secret";
    (maintenanceCacheService as any).getConfig = async () => ({
      enabled: true,
      status: "MAINTENANCE",
      bypassIps: [],
      allowedRoles: [],
    });

    try {
      const app = express();
      app.use("/api/v1", maintenanceGuard());
      app.use("/api/v1/users", userRouter);
      app.use(errorMiddleware);

      const unauth = await invokeApp(app, "/api/v1/users/internal/active-recipient-ids");
      assert.equal(unauth.status, 401);

      const badToken = await invokeApp(app, "/api/v1/users/internal/active-recipient-ids", {
        [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]: "wrong-secret",
      });
      assert.equal(badToken.status, 403);

      const badCursor = await invokeApp(
        app,
        "/api/v1/users/internal/active-recipient-ids?cursor=not-a-uuid",
        { [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]: "m2m-test-secret" },
      );
      assert.equal(badCursor.status, 422);

      const badLimitHigh = await invokeApp(
        app,
        "/api/v1/users/internal/active-recipient-ids?limit=1001",
        { [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]: "m2m-test-secret" },
      );
      assert.equal(badLimitHigh.status, 422);

      const badLimitZero = await invokeApp(
        app,
        "/api/v1/users/internal/active-recipient-ids?limit=0",
        { [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]: "m2m-test-secret" },
      );
      assert.equal(badLimitZero.status, 422);
    } finally {
      (envConfig.internalService as any).token = originalToken;
      (maintenanceCacheService as any).getConfig = originalGetConfig;
    }
  });

  describe("Live DB: cursor-paginated active recipient IDs across all roles", () => {
    let dbAvailable = false;
    let userRoleId = "";
    const createdUserIds: string[] = [];
    const suffix = crypto.randomUUID().slice(0, 8);

    before(async () => {
      try {
        await prisma.$queryRaw`SELECT 1`;
        const role = await prisma.role.findFirst({ where: { name: ROLES.USER } });
        if (role) {
          dbAvailable = true;
          userRoleId = role.id;
        }
      } catch {
        dbAvailable = false;
      }
    });

    after(async () => {
      if (createdUserIds.length > 0) {
        await prisma.user.deleteMany({ where: { id: { in: createdUserIds } } }).catch(() => {});
      }
      await prisma.$disconnect().catch(() => {});
    });

    it("returns active USER IDs via cursor pagination and excludes inactive or soft-deleted accounts", async (t) => {
      if (!dbAvailable) return t.skip("PostgreSQL unavailable");

      const activeA = await prisma.user.create({
        data: {
          email: `bcast-active-a-${suffix}@smartppe.local`,
          roleId: userRoleId,
          isActive: true,
          siteIds: [],
        },
      });
      const activeB = await prisma.user.create({
        data: {
          email: `bcast-active-b-${suffix}@smartppe.local`,
          roleId: userRoleId,
          isActive: true,
          siteIds: [],
        },
      });
      const inactive = await prisma.user.create({
        data: {
          email: `bcast-inactive-${suffix}@smartppe.local`,
          roleId: userRoleId,
          isActive: false,
          siteIds: [],
        },
      });
      const deleted = await prisma.user.create({
        data: {
          email: `bcast-deleted-${suffix}@smartppe.local`,
          roleId: userRoleId,
          isActive: true,
          deletedAt: new Date(),
          siteIds: [],
        },
      });
      createdUserIds.push(activeA.id, activeB.id, inactive.id, deleted.id);

      const repo = new UserRepository();
      const collected = new Set<string>();
      let cursor: string | undefined;
      let pages = 0;

      for (;;) {
        const batch = await repo.findActiveRecipientIdsBatch({ cursor, limit: 2 });
        pages++;
        for (const id of batch.ids) {
          collected.add(id);
        }
        if (!batch.nextCursor) break;
        assert.notEqual(batch.nextCursor, cursor);
        cursor = batch.nextCursor;
        assert.ok(pages < 1000, "Cursor loop safety guard");
      }

      assert.ok(collected.has(activeA.id), "Should include newly created active USER A");
      assert.ok(collected.has(activeB.id), "Should include newly created active USER B");
      assert.equal(collected.has(inactive.id), false, "Should exclude inactive user");
      assert.equal(collected.has(deleted.id), false, "Should exclude soft-deleted user");
    });

    it("serves GET /api/v1/users/internal/active-recipient-ids HTTP 200 with M2M token during maintenance", async (t) => {
      if (!dbAvailable) return t.skip("PostgreSQL unavailable");

      const originalToken = envConfig.internalService.token;
      const originalGetConfig = maintenanceCacheService.getConfig;
      (envConfig.internalService as any).token = "m2m-live-secret";
      (maintenanceCacheService as any).getConfig = async () => ({
        enabled: true,
        status: "MAINTENANCE",
        bypassIps: [],
        allowedRoles: [],
      });

      try {
        const app = express();
        app.use("/api/v1", maintenanceGuard());
        app.use("/api/v1/users", userRouter);
        app.use(errorMiddleware);

        const res = await invokeApp(app, "/api/v1/users/internal/active-recipient-ids?limit=5", {
          [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]: "m2m-live-secret",
        });

        assert.equal(res.status, 200);
        assert.equal(res.body.success, true);
        assert.ok(Array.isArray(res.body.data?.ids));
        assert.ok(res.body.data.ids.length <= 5);
        assert.ok(
          res.body.data.nextCursor === null || typeof res.body.data.nextCursor === "string",
        );
      } finally {
        (envConfig.internalService as any).token = originalToken;
        (maintenanceCacheService as any).getConfig = originalGetConfig;
      }
    });
  });
});
