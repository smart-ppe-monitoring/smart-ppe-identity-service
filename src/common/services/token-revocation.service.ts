import type { Prisma } from "@prisma/client";
import { prisma } from "../../database/prisma.client";
import { jwtConfig } from "../../config/jwt.config";
import { AUTH_REVOCATION_REDIS_KEYS } from "../constants/auth.constant";
import { parseDurationToMs } from "../helpers/date.helper";
import { getSharedRateLimitRedisClient } from "../../middlewares/rate-limit.middleware";

export interface RevocationCheckInput {
  userId?: string | null;
  roleId?: string | null;
  iat?: number;
}

export class TokenRevocationService {
  private getAccessTokenTtlSeconds(): number {
    const ttlMs = parseDurationToMs(jwtConfig.accessExpiresIn, 15 * 60 * 1000);
    return Math.max(1, Math.ceil(ttlMs / 1000));
  }

  private async setRevokedBeforeKey(
    key: string,
    revokedBeforeSec: number,
  ): Promise<void> {
    const redis = getSharedRateLimitRedisClient();
    if (!redis) return;

    const ttlSeconds = this.getAccessTokenTtlSeconds();
    try {
      await redis.set(key, String(revokedBeforeSec), "EX", ttlSeconds);
    } catch (err: any) {
      console.warn(
        `[TokenRevocationService] Failed to set Redis revocation key ${key}:`,
        err?.message || err,
      );
    }
  }

  /**
   * Thu hồi quyền truy cập hiện tại của user:
   * - Nếu revokeSessions=true (khóa, xóa mềm, reset mật khẩu): xóa toàn bộ RefreshToken trong DB (trong tx nếu có).
   * - Ghi mốc auth:revoked_before:{userId} = floor(now/1000) lên Redis với TTL = JWT access TTL.
   */
  async revokeUserAccess(
    userId: string,
    options?: {
      revokeSessions?: boolean;
      tx?: Prisma.TransactionClient;
      revokedAtSeconds?: number;
    },
  ): Promise<void> {
    if (!userId) return;

    if (options?.revokeSessions) {
      const db = options.tx ?? prisma;
      await db.refreshToken.deleteMany({
        where: { userId },
      });
    }

    const revokedBeforeSec =
      options?.revokedAtSeconds ?? Math.floor(Date.now() / 1000);
    await this.setRevokedBeforeKey(
      `${AUTH_REVOCATION_REDIS_KEYS.USER_PREFIX}${userId}`,
      revokedBeforeSec,
    );
  }

  /**
   * Thu hồi sớm toàn bộ Access Token đang lưu hành của một vai trò khi thay đổi ma trận quyền.
   */
  async revokeRoleAccess(
    roleId: string,
    revokedAtSeconds?: number,
  ): Promise<void> {
    if (!roleId) return;
    const revokedBeforeSec =
      revokedAtSeconds ?? Math.floor(Date.now() / 1000);
    await this.setRevokedBeforeKey(
      `${AUTH_REVOCATION_REDIS_KEYS.ROLE_PREFIX}${roleId}`,
      revokedBeforeSec,
    );
  }

  /**
   * Kiểm tra token có bị thu hồi trước thời điểm phát hành (`payload.iat < revokedBefore`) hay không.
   * Áp dụng strict `<` để tránh từ chối token vừa được cấp mới trong cùng một giây.
   * Nếu Redis không sẵn sàng hoặc lỗi -> fail-open + log cảnh báo.
   */
  async isTokenRevoked(input: RevocationCheckInput): Promise<boolean> {
    if (typeof input.iat !== "number" || !Number.isFinite(input.iat)) {
      return false;
    }

    const redis = getSharedRateLimitRedisClient();
    if (!redis) {
      return false;
    }

    const keys: string[] = [];
    if (input.userId) {
      keys.push(`${AUTH_REVOCATION_REDIS_KEYS.USER_PREFIX}${input.userId}`);
    }
    if (input.roleId) {
      keys.push(`${AUTH_REVOCATION_REDIS_KEYS.ROLE_PREFIX}${input.roleId}`);
    }
    if (keys.length === 0) {
      return false;
    }

    try {
      const values = await redis.mget(...keys);
      for (const raw of values) {
        if (raw === null || raw === undefined) continue;
        const revokedBefore = Number(raw);
        if (Number.isFinite(revokedBefore) && input.iat < revokedBefore) {
          return true;
        }
      }
      return false;
    } catch (err: any) {
      console.warn(
        "[TokenRevocationService] Redis revocation check failed (fail-open):",
        err?.message || err,
      );
      return false;
    }
  }
}

export const tokenRevocationService = new TokenRevocationService();
