import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { envConfig, envSchema } from "../src/config/env.config";
import { JwtKeyService } from "../src/common/services/jwt-key.service";

describe("GRP-P0-01: Identity envSchema & JwtKeyService production safety", () => {
  const baseProdEnv = {
    NODE_ENV: "production",
    IDENTITY_DATABASE_URL:
      "postgresql://ppe_identity_user:pass@ppe-postgres:5432/ppe_identity_db",
    JWT_ALGORITHM: "RS256",
    JWT_ACCESS_SECRET: "a".repeat(32),
    JWT_REFRESH_SECRET: "b".repeat(32),
    JWT_TEMP_SECRET: "d".repeat(32),
    ENCRYPTION_KEY: "c".repeat(32),
    GOOGLE_OAUTH_ALLOWED_REDIRECT_URIS: "https://fe-ppe.vercel.app/auth/callback",
    CORS_ALLOWED_ORIGINS: "https://fe-ppe.vercel.app",
    GATEWAY_INTERNAL_SECRET: "g".repeat(32),
  };

  it("accepts JWT_ACCESS_PRIVATE_KEY_PATH and CORS_ALLOWED_ORIGINS in production", () => {
    const parsed = envSchema.safeParse({
      ...baseProdEnv,
      JWT_ACCESS_PRIVATE_KEY_PATH: "./keys/private.key.pem",
    });

    assert.equal(parsed.success, true);
    if (parsed.success) {
      assert.equal(parsed.data.REDIS_PORT, 6379);
    }
  });

  it("rejects wildcard CORS_ALLOWED_ORIGINS in production", () => {
    const parsed = envSchema.safeParse({
      ...baseProdEnv,
      JWT_PRIVATE_KEY: "./keys/private.key.pem",
      CORS_ALLOWED_ORIGINS: "*",
    });

    assert.equal(parsed.success, false);
  });

  it("rejects production when both JWT_PRIVATE_KEY and JWT_ACCESS_PRIVATE_KEY_PATH are empty", () => {
    const parsed = envSchema.safeParse({
      ...baseProdEnv,
      JWT_PRIVATE_KEY: "",
      JWT_ACCESS_PRIVATE_KEY_PATH: "",
    });

    assert.equal(parsed.success, false);
  });

  it("rejects missing JWT_TEMP_SECRET, JWT_TEMP_SECRET === JWT_REFRESH_SECRET, and HS256 in production", () => {
    const missingTemp = envSchema.safeParse({
      ...baseProdEnv,
      JWT_PRIVATE_KEY: "./keys/private.key.pem",
      JWT_TEMP_SECRET: "",
    });
    assert.equal(missingTemp.success, false);

    const reusedTemp = envSchema.safeParse({
      ...baseProdEnv,
      JWT_PRIVATE_KEY: "./keys/private.key.pem",
      JWT_TEMP_SECRET: baseProdEnv.JWT_REFRESH_SECRET,
    });
    assert.equal(reusedTemp.success, false);

    const hs256Algo = envSchema.safeParse({
      ...baseProdEnv,
      JWT_PRIVATE_KEY: "./keys/private.key.pem",
      JWT_ALGORITHM: "HS256",
    });
    assert.equal(hs256Algo.success, false);
  });

  it("JwtKeyService refuses ephemeral keypair generation in NODE_ENV=production when keys are missing", () => {
    const origNodeEnv = envConfig.nodeEnv;
    const origPriv = envConfig.jwt.privateKey;
    const origPub = envConfig.jwt.publicKey;
    const origExistsSync = fs.existsSync;

    const privPath = path.resolve(process.cwd(), "keys", "private.key.pem");
    const pubPath = path.resolve(process.cwd(), "keys", "public.key.pem");

    try {
      (envConfig as any).nodeEnv = "production";
      (envConfig.jwt as any).privateKey = "";
      (envConfig.jwt as any).publicKey = "";
      (fs as any).existsSync = (target: fs.PathLike) => {
        const str = String(target);
        if (str === privPath || str === pubPath) return false;
        return origExistsSync(target);
      };

      assert.throws(() => {
        new JwtKeyService();
      }, /refusing to generate ephemeral keypair/);
    } finally {
      (envConfig as any).nodeEnv = origNodeEnv;
      (envConfig.jwt as any).privateKey = origPriv;
      (envConfig.jwt as any).publicKey = origPub;
      (fs as any).existsSync = origExistsSync;
    }
  });
});
