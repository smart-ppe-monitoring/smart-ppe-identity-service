import { describe, it } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import jwt from "jsonwebtoken";
import { CronService } from "../src/modules/cron/cron.service";
import { createRateLimiter } from "../src/middlewares/rate-limit.middleware";
import { EventBusService } from "../src/common/services/event-bus.service";
import { EVENT_NAMES } from "../src/common/constants/event.constant";
import { MailService } from "../src/common/services/mail.service";
import { mailConfig } from "../src/config/mail.config";
import { envConfig } from "../src/config/env.config";
import { authMiddleware } from "../src/middlewares/auth.middleware";
import { jwtKeyService } from "../src/common/services/jwt-key.service";
import { permissionCacheService } from "../src/common/services/permission-cache.service";
import { AppError } from "../src/common/errors/app-error";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { isUuid } from "../src/common/helpers/uuid.helper";
import { GATEWAY_HEADERS } from "../src/common/constants/gateway.constant";
import app from "../src/identity.app";
import { UserService } from "../src/modules/users/user.service";

describe("Mục 10: Identity Service Backbone Hardening", () => {
  it("CronService passes ISO YYYY-MM-DD query dates to reporting-service and strips query strings from avatar URL cleanup", async () => {
    const requestedUrls: string[] = [];
    const deletedKeys: string[] = [];

    const mockRepo: any = {
      getActivityStats: async () => ({ totalUsers: 5, newUsers: 1, activeUsers: 5 }),
      findAdminUsers: async () => [],
      getAllUserAvatarUrls: async () => [
        "https://minio.local/ppe-evidences/avatars/u1/pic.webp?X-Amz-Signature=abc",
      ],
    };
    const mockR2: any = {
      listObjects: async () => [
        { key: "avatars/u1/pic.webp", lastModified: new Date(0) },
        { key: "avatars/u2/orphan.webp", lastModified: new Date(0) },
      ],
      deleteFiles: async (keys: string[]) => {
        deletedKeys.push(...keys);
        return { deleted: keys, failed: [] };
      },
    };
    const mockFetch: any = async (url: string) => {
      requestedUrls.push(url);
      return new Response(JSON.stringify({ data: { totalIncidents: 12 } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    const origInternalToken = envConfig.internalService.token;
    (envConfig.internalService as any).token = "test-internal-token-32-characters-xx";
    try {
      const cron = new CronService(
        mockRepo,
        mockR2,
        {} as any,
        {} as any,
        {} as any,
        { internalFetch: mockFetch, enablePubSub: false },
      );

      await cron.executeSummaryDigest({ period: "DAILY", skipAuditLog: true });
      assert.equal(requestedUrls.length, 1);
      const parsed = new URL(requestedUrls[0]);
      assert.match(parsed.searchParams.get("startDate") || "", /^\d{4}-\d{2}-\d{2}$/);
      assert.match(parsed.searchParams.get("endDate") || "", /^\d{4}-\d{2}-\d{2}$/);

      await cron.executeUploadsCleanup(1, { skipAuditLog: true });
      assert.deepEqual(deletedKeys, ["avatars/u2/orphan.webp"]);
    } finally {
      (envConfig.internalService as any).token = origInternalToken;
    }
  });

  it("createRateLimiter buckets distinct req.path values together via normalized routePrefix", () => {
    const limiter = createRateLimiter({ maxRequests: 2, windowMs: 60_000 });
    const makeRes = () => {
      const res: any = {
        statusCode: 200,
        headers: {},
        setHeader(k: string, v: any) {
          this.headers[k] = v;
        },
        status(code: number) {
          this.statusCode = code;
          return this;
        },
        json(body: any) {
          this.body = body;
          return this;
        },
      };
      return res;
    };

    let nextCount = 0;
    const req1: any = { ip: "203.0.113.1", baseUrl: "/api/v1", path: "/users/1" };
    const req2: any = { ip: "203.0.113.1", baseUrl: "/api/v1", path: "/users/2" };
    const req3: any = { ip: "203.0.113.1", baseUrl: "/api/v1", path: "/users/3" };

    limiter(req1, makeRes(), () => nextCount++);
    limiter(req2, makeRes(), () => nextCount++);
    const blockedRes = makeRes();
    limiter(req3, blockedRes, () => nextCount++);

    assert.equal(nextCount, 2);
    assert.equal(blockedRes.statusCode, 429);
    assert.equal(blockedRes.body.code, ERROR_CODE.RATE_LIMIT_EXCEEDED);
  });

  it("EventBusService fans out USER_SOFT_DELETED to both identity and media queues when media.standalone=true", async () => {
    const bus = new EventBusService({ createOutbox: async () => null } as any);
    const identityAdded: string[] = [];
    const mediaAdded: string[] = [];
    const origStandalone = envConfig.media.standalone;
    (envConfig.media as any).standalone = true;
    (bus as any).isRedisAvailable = true;
    (bus as any).queue = {
      add: async (name: string) => {
        identityAdded.push(name);
      },
      close: async () => {},
    };
    (bus as any).mediaQueue = {
      add: async (name: string) => {
        mediaAdded.push(name);
      },
      close: async () => {},
    };

    try {
      await bus.publish(
        EVENT_NAMES.USER_SOFT_DELETED,
        { userId: "01950000-0000-7000-8000-000000000001", deletedAt: new Date() },
        { useOutbox: false },
      );
      assert.deepEqual(identityAdded, [EVENT_NAMES.USER_SOFT_DELETED]);
      assert.deepEqual(mediaAdded, [EVENT_NAMES.USER_SOFT_DELETED]);
    } finally {
      (envConfig.media as any).standalone = origStandalone;
      await bus.close();
    }
  });

  it("MailService fails closed in production when unconfigured and rejects on Resend failure without SMTP", async () => {
    const mail = new MailService();
    const origNodeEnv = envConfig.nodeEnv;
    const origEnvResend = envConfig.mail.resendApiKey;
    const origEnvWebhook = envConfig.mail.webhookUrl;
    const origProcResend = process.env.RESEND_API_KEY;
    const origProcWebhook = process.env.MAIL_WEBHOOK_URL;
    const origUser = mailConfig.auth.user;
    const origPass = mailConfig.auth.pass;
    const origFetch = globalThis.fetch;

    try {
      (envConfig as any).nodeEnv = "production";
      delete process.env.RESEND_API_KEY;
      delete process.env.MAIL_WEBHOOK_URL;
      (envConfig.mail as any).resendApiKey = "";
      (envConfig.mail as any).webhookUrl = "";
      mailConfig.auth.user = "";
      mailConfig.auth.pass = "";

      await assert.rejects(
        () => mail.sendVerificationEmail("u@ppe.local", "tok"),
        (err: any) => err instanceof AppError && err.statusCode === 503,
      );

      (envConfig.mail as any).resendApiKey = "re_test_key";
      globalThis.fetch = (async () =>
        new Response("boom", { status: 500 })) as typeof fetch;

      await assert.rejects(() =>
        mail.sendVerificationEmail("u@ppe.local", "tok"),
      );
    } finally {
      (envConfig as any).nodeEnv = origNodeEnv;
      (envConfig.mail as any).resendApiKey = origEnvResend;
      (envConfig.mail as any).webhookUrl = origEnvWebhook;
      if (origProcResend !== undefined) process.env.RESEND_API_KEY = origProcResend;
      if (origProcWebhook !== undefined) process.env.MAIL_WEBHOOK_URL = origProcWebhook;
      mailConfig.auth.user = origUser;
      mailConfig.auth.pass = origPass;
      globalThis.fetch = origFetch;
    }
  });

  it("authMiddleware rejects tokens missing purpose with 401 and returns 503 when getUserState throws a DB error", async () => {
    const noPurposeToken = jwt.sign(
      {
        id: "01950000-0000-7000-8000-000000000001",
        email: "a@ppe.local",
        role: "ADMIN",
      },
      jwtKeyService.getPrivateKeyPem(),
      {
        algorithm: "RS256",
        keyid: jwtKeyService.getKeyId(),
        expiresIn: "5m",
      },
    );
    let err1: any = null;
    await authMiddleware(
      { headers: { authorization: `Bearer ${noPurposeToken}` }, path: "/users" } as any,
      {} as any,
      (e?: any) => {
        err1 = e;
      },
    );
    assert.ok(err1 instanceof AppError);
    assert.equal(err1.statusCode, 401);

    const validToken = jwtKeyService.signAccessToken({
      id: "01950000-0000-7000-8000-000000000001",
      email: "a@ppe.local",
      role: "ADMIN",
    });
    const origGetUserState = permissionCacheService.getUserState;
    (permissionCacheService as any).getUserState = async () => {
      throw new Error("ECONNRESET");
    };
    try {
      let err2: any = null;
      await authMiddleware(
        { headers: { authorization: `Bearer ${validToken}` }, path: "/users" } as any,
        {} as any,
        (e?: any) => {
          err2 = e;
        },
      );
      assert.ok(err2 instanceof AppError);
      assert.equal(err2.statusCode, 503);
      assert.equal(err2.code, ERROR_CODE.SERVICE_UNAVAILABLE);
    } finally {
      (permissionCacheService as any).getUserState = origGetUserState;
    }
  });

  it("serves /api/v1/users/internal/* without X-Gateway-Secret using X-Internal-Service-Token and rejects 36-hyphen UUIDs", async () => {
    assert.equal(isUuid("------------------------------------"), false);

    const origNodeEnv = envConfig.nodeEnv;
    const origSecret = envConfig.gateway.internalSecret;
    const origToken = envConfig.internalService.token;
    const origFindActive = UserService.prototype.findActiveRecipientIds;

    (envConfig as any).nodeEnv = "production";
    (envConfig.gateway as any).internalSecret = "gw-secret-test-value-32-chars-minimum";
    (envConfig.internalService as any).token = "m2m-token-test-value-32-chars-minimum";
    UserService.prototype.findActiveRecipientIds = async () => ({
      items: [],
      nextCursor: null,
      hasMore: false,
    });

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as { port: number };

    try {
      const m2mRes = await fetch(
        `http://127.0.0.1:${port}/api/v1/users/internal/active-recipient-ids?limit=5`,
        {
          headers: {
            [GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN]:
              "m2m-token-test-value-32-chars-minimum",
          },
        },
      );
      assert.equal(m2mRes.status, 200);

      const gwBlockedRes = await fetch(
        `http://127.0.0.1:${port}/api/v1/users`,
      );
      assert.equal(gwBlockedRes.status, 403);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      (envConfig as any).nodeEnv = origNodeEnv;
      (envConfig.gateway as any).internalSecret = origSecret;
      (envConfig.internalService as any).token = origToken;
      UserService.prototype.findActiveRecipientIds = origFindActive;
    }
  });
});
