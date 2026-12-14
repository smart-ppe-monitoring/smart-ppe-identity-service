import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { envSchema } from "../src/config/env.config";
import { createRequireGatewayOrigin } from "../src/middlewares/request-id.middleware";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { EVENT_BUS_CONSTANTS } from "../src/common/constants/event.constant";
import { NOTIFICATION_CHANNEL } from "../src/common/constants/notification.constant";
import { DEFAULT_SAFETY_CONFIG } from "../src/common/constants/site.constant";

describe("GRP-P1-03 & GRP-P1-04: Identity hardening, queue isolation & constants sync", () => {
  const baseProdEnv = {
    NODE_ENV: "production",
    IDENTITY_DATABASE_URL:
      "postgresql://ppe_identity_user:pass@ppe-postgres:5432/ppe_identity_db",
    JWT_ALGORITHM: "RS256",
    JWT_ACCESS_PRIVATE_KEY_PATH: "./keys/private.key.pem",
    JWT_ACCESS_SECRET: "a".repeat(32),
    JWT_REFRESH_SECRET: "b".repeat(32),
    JWT_TEMP_SECRET: "t".repeat(32),
    ENCRYPTION_KEY: "c".repeat(32),
    GOOGLE_OAUTH_ALLOWED_REDIRECT_URIS: "https://fe-ppe.vercel.app/auth/callback",
    CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
  };

  it("GRP-P1-03: rejects missing, short, or change_me GATEWAY_INTERNAL_SECRET in production", () => {
    const missing = envSchema.safeParse(baseProdEnv);
    assert.equal(missing.success, false);

    const short = envSchema.safeParse({
      ...baseProdEnv,
      GATEWAY_INTERNAL_SECRET: "short",
    });
    assert.equal(short.success, false);

    const placeholder = envSchema.safeParse({
      ...baseProdEnv,
      GATEWAY_INTERNAL_SECRET: "change_me_in_production_gateway_secret_32",
    });
    assert.equal(placeholder.success, false);

    const valid = envSchema.safeParse({
      ...baseProdEnv,
      GATEWAY_INTERNAL_SECRET: "g".repeat(32),
    });
    assert.equal(valid.success, true);
  });

  it("GRP-P1-03: createRequireGatewayOrigin fails closed in production when secret is missing while keeping health/jwks exempt", () => {
    const origNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = "production";
    try {
      const middleware = createRequireGatewayOrigin("");

      let apiErr: any;
      middleware(
        { path: "/api/v1/users", originalUrl: "/api/v1/users", headers: {} } as any,
        {} as any,
        (err?: any) => {
          apiErr = err;
        },
      );
      assert.ok(apiErr);
      assert.equal(apiErr.statusCode, 403);
      assert.equal(apiErr.code, ERROR_CODE.GATEWAY_REQUIRED);

      let jwksErr: any = "unset";
      middleware(
        {
          path: "/.well-known/jwks.json",
          originalUrl: "/.well-known/jwks.json",
          headers: {},
        } as any,
        {} as any,
        (err?: any) => {
          jwksErr = err;
        },
      );
      assert.equal(jwksErr, undefined);
    } finally {
      process.env.NODE_ENV = origNodeEnv;
    }
  });

  it("GRP-P1-04: isolates Identity worker queue name from shared backbone queue", () => {
    assert.equal(EVENT_BUS_CONSTANTS.IDENTITY_QUEUE_NAME, "events-identity-queue");
    assert.notEqual(
      EVENT_BUS_CONSTANTS.IDENTITY_QUEUE_NAME,
      EVENT_BUS_CONSTANTS.QUEUE_NAME,
    );

    const workerSrc = fs.readFileSync(
      path.resolve(__dirname, "../src/common/workers/event-bus.worker.ts"),
      "utf-8",
    );
    assert.match(workerSrc, /EVENT_BUS_CONSTANTS\.IDENTITY_QUEUE_NAME/);
  });

  it("GRP-P1-04: prisma/seed.ts contains all 5 missing broker/reliability/audit permissions and constants match shared-contracts", () => {
    const seedSrc = fs.readFileSync(
      path.resolve(__dirname, "../prisma/seed.ts"),
      "utf-8",
    );
    for (const key of [
      "AUDIT_LOG_EXPORT",
      "PPE_BROKER_PUBLISH",
      "PPE_BROKER_MANAGE",
      "PPE_RELIABILITY_READ",
      "PPE_RELIABILITY_MANAGE",
    ]) {
      assert.ok(seedSrc.includes(`name: "${key}"`), `Missing ${key} in seed.ts`);
    }

    assert.equal(NOTIFICATION_CHANNEL.ZALO_BOT, "ZALO_BOT");
    assert.equal(DEFAULT_SAFETY_CONFIG.CONFIRMATION_DURATION, 2);
    assert.equal(DEFAULT_SAFETY_CONFIG.HELMET_CONFIRMATION_DURATION, 2);
    assert.equal(DEFAULT_SAFETY_CONFIG.VEST_CONFIRMATION_DURATION, 4);
  });
});
