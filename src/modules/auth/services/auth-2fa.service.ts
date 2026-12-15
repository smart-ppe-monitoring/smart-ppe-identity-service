import crypto from "crypto";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { AuthRepository } from "../auth.repository";
import { AppError } from "../../../common/errors/app-error";
import { ERROR_CODE, ErrorCode } from "../../../common/errors/error-code";
import { jwtConfig } from "../../../config/jwt.config";
import { envConfig } from "../../../config/env.config";
import { jwtKeyService } from "../../../common/services/jwt-key.service";
import { JWT_PURPOSE } from "../../../common/constants/jwt.constant";
import {
  Setup2FAResponseDto,
  Enable2FADto,
  Enable2FAResponseDto,
  Verify2FALoginDto,
  LoginResponseDto,
  Disable2FADto,
  RegenerateBackupCodesDto,
} from "../auth.dto";
import {
  AUDIT_ACTION,
  AUDIT_TARGET_TYPE,
} from "../../../common/constants/audit-log.constant";
import {
  encryptSecret,
  decryptSecret,
  hashToken,
} from "../../../common/helpers/crypto.helper";
import {
  generateTotpSecret,
  generateOtpauthUri,
  verifyTotpCode,
  findTotpCounter,
  generateBackupCodes,
} from "../../../common/helpers/totp.helper";
import {
  generateDeviceHash,
  parseUserAgent,
} from "../../../common/helpers/user-agent.helper";
import { permissionCacheService } from "../../../common/services/permission-cache.service";
import { PERMISSIONS } from "../../../common/constants/permission.constant";
import { getSharedRateLimitRedisClient } from "../../../middlewares/rate-limit.middleware";

export type IssueAuthTokensFn = (
  user: {
    id: string;
    email: string | null;
    fullName: string | null;
    role: { name: string };
    roleId: string;
    siteIds?: string[];
    mustChangePassword?: boolean;
  },
  metadata?: { userAgent?: string; ipAddress?: string },
) => Promise<LoginResponseDto>;

const consumedTempTokens = new Map<string, number>();
const TEMP_TOKEN_REDIS_PREFIX = "auth:2fa:consumed:";

function pruneExpiredTempTokens(now: number = Date.now()): void {
  for (const [key, expiresAt] of consumedTempTokens.entries()) {
    if (expiresAt <= now) {
      consumedTempTokens.delete(key);
    }
  }
}

function buildTempTokenKey(payload: { jti?: unknown }, rawToken: string): string {
  if (typeof payload.jti === "string" && payload.jti.trim()) {
    return `jti:${payload.jti.trim()}`;
  }
  return `tok:${hashToken(rawToken)}`;
}

async function isTempTokenConsumed(key: string): Promise<boolean> {
  const now = Date.now();
  pruneExpiredTempTokens(now);
  const expiresAt = consumedTempTokens.get(key);
  if (expiresAt !== undefined && expiresAt > now) {
    return true;
  }

  const redis = getSharedRateLimitRedisClient();
  if (redis) {
    try {
      const exists = await redis.get(`${TEMP_TOKEN_REDIS_PREFIX}${key}`);
      if (exists !== null) {
        return true;
      }
    } catch {
      // Fallback to in-memory store
    }
  }
  return false;
}

async function tryConsumeTempToken(
  key: string,
  expiresAtMs: number,
): Promise<boolean> {
  const now = Date.now();
  pruneExpiredTempTokens(now);
  const ttlMs = Math.max(expiresAtMs - now, 1000);

  const redis = getSharedRateLimitRedisClient();
  if (redis) {
    try {
      const ok = await redis.set(
        `${TEMP_TOKEN_REDIS_PREFIX}${key}`,
        "1",
        "PX",
        ttlMs,
        "NX",
      );
      if (ok !== "OK") {
        return false;
      }
      consumedTempTokens.set(key, now + ttlMs);
      return true;
    } catch {
      // Fallback to in-memory store if Redis errors
    }
  }

  const existing = consumedTempTokens.get(key);
  if (existing !== undefined && existing > now) {
    return false;
  }
  consumedTempTokens.set(key, now + ttlMs);
  return true;
}

export function clearConsumedTempTokens(): void {
  consumedTempTokens.clear();
  usedTotpCounters.clear();
}

// SF-8: Chống tái sử dụng cùng mã TOTP trong cửa sổ ±30s (RFC 6238 §5.2): chỉ chấp nhận counter > counter đã dùng
const usedTotpCounters = new Map<string, { counter: number; expiresAt: number }>();
const TOTP_REPLAY_TTL_MS = 90_000;
const TOTP_REDIS_PREFIX = "auth:2fa:totp-last:";
const CLAIM_TOTP_COUNTER_LUA =
  "local v = redis.call('GET', KEYS[1]) " +
  "if v and tonumber(v) >= tonumber(ARGV[1]) then return 0 end " +
  "redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2]) return 1";

async function claimTotpCounter(userId: string, counter: number): Promise<boolean> {
  const redis = getSharedRateLimitRedisClient();
  if (redis) {
    try {
      const ok = await redis.eval(
        CLAIM_TOTP_COUNTER_LUA,
        1,
        `${TOTP_REDIS_PREFIX}${userId}`,
        String(counter),
        String(TOTP_REPLAY_TTL_MS),
      );
      return Number(ok) === 1;
    } catch {
      // Fallback to in-memory store if Redis errors
    }
  }

  const now = Date.now();
  for (const [key, entry] of usedTotpCounters.entries()) {
    if (entry.expiresAt <= now) usedTotpCounters.delete(key);
  }
  const last = usedTotpCounters.get(userId);
  if (last && last.counter >= counter) {
    return false;
  }
  usedTotpCounters.set(userId, { counter, expiresAt: now + TOTP_REPLAY_TTL_MS });
  return true;
}

/** Xác thực mã TOTP và đánh dấu time-step đã dùng (single-use). */
async function verifyAndClaimTotp(
  userId: string,
  secret: string,
  code: string,
): Promise<boolean> {
  const counter = findTotpCounter(secret, code);
  return counter !== null && (await claimTotpCounter(userId, counter));
}

export class Auth2FAService {
  constructor(
    private readonly getRepo: () => AuthRepository,
    private readonly issueTokens?: IssueAuthTokensFn,
  ) {}

  private get repository(): AuthRepository {
    return this.getRepo();
  }

  private assertNotLockedOut(lockedUntil?: Date | null): void {
    if (lockedUntil && lockedUntil > new Date()) {
      const remainingMinutes = Math.max(
        1,
        Math.ceil((lockedUntil.getTime() - Date.now()) / (60 * 1000)),
      );
      throw new AppError(
        `Tài khoản đã bị tạm khóa do nhập sai thông tin xác thực quá nhiều lần. Vui lòng thử lại sau ${remainingMinutes} phút hoặc đặt lại mật khẩu.`,
        423,
        ERROR_CODE.ACCOUNT_LOCKED,
      );
    }
  }

  private async recordFailedVerificationAttempt(
    user: {
      id: string;
      failedLoginAttempts?: number | null;
      lockedUntil?: Date | null;
    },
    options: {
      errorCode: ErrorCode;
      invalidMessage: string;
      trigger: string;
      metadata?: { ipAddress?: string; userAgent?: string };
    },
  ): Promise<never> {
    const MAX_FAILED_ATTEMPTS = 5;
    const LOCKOUT_DURATION_MS = 15 * 60 * 1000;
    let nextAttempts: number;
    let lockedUntil: Date | null = null;

    if (typeof this.repository.recordFailedLoginAttempt === "function") {
      const attemptResult = await this.repository.recordFailedLoginAttempt(
        user.id,
        MAX_FAILED_ATTEMPTS,
        LOCKOUT_DURATION_MS,
      );
      nextAttempts = attemptResult.failedLoginAttempts;
      lockedUntil = attemptResult.lockedUntil;
    } else {
      const isLockoutExpired = user.lockedUntil && user.lockedUntil <= new Date();
      const currentAttempts = isLockoutExpired ? 0 : user.failedLoginAttempts || 0;
      nextAttempts = currentAttempts + 1;
      lockedUntil =
        nextAttempts >= MAX_FAILED_ATTEMPTS
          ? new Date(Date.now() + LOCKOUT_DURATION_MS)
          : null;
      if (typeof this.repository.updateLockout === "function") {
        await this.repository.updateLockout(user.id, {
          failedLoginAttempts: nextAttempts,
          lockedUntil,
        });
      }
    }

    if (nextAttempts >= MAX_FAILED_ATTEMPTS) {
      if (typeof this.repository.createAuditLog === "function") {
        await this.repository
          .createAuditLog({
            actorId: user.id,
            action: AUDIT_ACTION.ACCOUNT_LOCKED,
            targetType: AUDIT_TARGET_TYPE.USER,
            targetId: user.id,
            details: {
              failedAttempts: nextAttempts,
              lockedUntil,
              trigger: options.trigger,
            },
            ipAddress: options.metadata?.ipAddress,
            userAgent: options.metadata?.userAgent,
          })
          .catch(() => {});
      }

      throw new AppError(
        "Tài khoản đã bị tạm khóa 15 phút do nhập sai thông tin xác thực 5 lần liên tiếp. Vui lòng thử lại sau hoặc đặt lại mật khẩu.",
        423,
        ERROR_CODE.ACCOUNT_LOCKED,
      );
    }

    const remaining = MAX_FAILED_ATTEMPTS - nextAttempts;
    throw new AppError(
      `${options.invalidMessage}. Bạn còn ${remaining} lần thử trước khi tài khoản bị khóa.`,
      400,
      options.errorCode,
    );
  }

  private async resetLockoutIfNeeded(user: {
    id: string;
    failedLoginAttempts?: number | null;
    lockedUntil?: Date | null;
  }): Promise<void> {
    if (
      ((user.failedLoginAttempts || 0) > 0 || user.lockedUntil) &&
      typeof this.repository.updateLockout === "function"
    ) {
      await this.repository.updateLockout(user.id, {
        failedLoginAttempts: 0,
        lockedUntil: null,
      });
    }
  }

  async setup2FA(userId: string): Promise<Setup2FAResponseDto> {
    const user = await this.repository.findById(userId);
    if (!user) {
      throw new AppError("User not found", 404, ERROR_CODE.NOT_FOUND);
    }

    if (user.twoFactorEnabled) {
      throw new AppError(
        "Xác thực 2 bước đã được kích hoạt trên tài khoản này",
        400,
        ERROR_CODE.TWO_FACTOR_ALREADY_ENABLED,
      );
    }

    const secret = generateTotpSecret(20);

    // SEC (F-07): Lưu pending secret phía server kèm timestamp để ngăn kịch bản
    // client gửi secret do attacker kiểm soát để takeover 2FA flow.
    const pendingPayload = JSON.stringify({
      secret,
      createdAt: Date.now(),
    });
    await this.repository.savePendingTwoFactorSecret(
      userId,
      encryptSecret(pendingPayload),
    );

    const issuer = envConfig.twoFactor.issuer;
    const otpauthUrl = generateOtpauthUri({
      issuer,
      accountName: user.email || user.id,
      secret,
    });

    return { secret, otpauthUrl };
  }

  async enable2FA(
    userId: string,
    data: Enable2FADto,
    metadata?: {
      ipAddress?: string;
      userAgent?: string;
      currentRefreshToken?: string;
    },
  ): Promise<Enable2FAResponseDto> {
    const user = await this.repository.findById(userId);
    if (!user) {
      throw new AppError("User not found", 404, ERROR_CODE.NOT_FOUND);
    }

    if (user.twoFactorEnabled) {
      throw new AppError(
        "Xác thực 2 bước đã được kích hoạt trước đó",
        400,
        ERROR_CODE.TWO_FACTOR_ALREADY_ENABLED,
      );
    }

    // SEC (F-07): Lấy pending secret đã được server lưu trữ an toàn thay vì
    // hoàn toàn tin tưởng secret gửi lên từ client.
    if (!user.twoFactorSecret) {
      throw new AppError(
        "Vui lòng thực hiện bước thiết lập 2FA (setup) trước khi kích hoạt",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    let serverSecret = "";
    try {
      const decrypted = decryptSecret(user.twoFactorSecret);
      try {
        const parsed = JSON.parse(decrypted);
        if (parsed.secret && typeof parsed.createdAt === "number") {
          const EXPIRY_MS = 10 * 60 * 1000; // 10 phút hiệu lực cho phiên setup
          if (Date.now() - parsed.createdAt > EXPIRY_MS) {
            throw new AppError(
              "Phiên thiết lập 2FA đã hết hạn (quá 10 phút), vui lòng thiết lập lại",
              400,
              ERROR_CODE.BAD_REQUEST,
            );
          }
          serverSecret = parsed.secret;
        } else {
          serverSecret = decrypted;
        }
      } catch (jsonErr: any) {
        if (jsonErr instanceof AppError) throw jsonErr;
        serverSecret = decrypted;
      }
    } catch (err: any) {
      if (err instanceof AppError) throw err;
      throw new AppError(
        "Dữ liệu phiên thiết lập 2FA không hợp lệ",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    // Nếu client gửi secret (tương thích ngược), kiểm tra xem có khớp serverSecret không
    if (data.secret && data.secret !== serverSecret) {
      throw new AppError(
        "Mã bí mật TOTP không khớp với phiên thiết lập hiện tại",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    const isValid = await verifyAndClaimTotp(userId, serverSecret, data.code);
    if (!isValid) {
      throw new AppError(
        "Mã xác thực TOTP không chính xác hoặc đã hết hạn",
        400,
        ERROR_CODE.TWO_FACTOR_INVALID_CODE,
      );
    }

    const encryptedSecret = encryptSecret(serverSecret);
    const { plainCodes, hashedCodes } = generateBackupCodes(8);

    // Cập nhật trạng thái 2FA và thu hồi phiên đăng nhập khác trong cùng transaction nguyên tử
    if (typeof this.repository.enable2FAAndRevokeOtherSessions === "function") {
      await this.repository.enable2FAAndRevokeOtherSessions(
        userId,
        encryptedSecret,
        hashedCodes,
        metadata?.currentRefreshToken,
      );
    } else {
      await this.repository.enable2FA(userId, encryptedSecret, hashedCodes);
      await this.repository.revokeOtherSessions(
        userId,
        metadata?.currentRefreshToken,
      );
    }
    permissionCacheService.invalidateUser(userId);

    await this.repository.createAuditLog({
      actorId: userId,
      action: AUDIT_ACTION.ENABLE_2FA,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: userId,
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });

    return { backupCodes: plainCodes };
  }

  async verify2FALogin(
    data: Verify2FALoginDto,
    metadata?: { userAgent?: string; ipAddress?: string },
  ): Promise<LoginResponseDto> {
    let payload: any;
    try {
      // SEC: Verify bằng jwtConfig.tempSecret (riêng biệt), không dùng accessSecret
      // Đảm bảo token confusion attack không thể xảy ra từ phía verify
      payload = jwt.verify(data.tempToken, jwtConfig.tempSecret, {
        algorithms: ["HS256"],
      });
    } catch {
      throw new AppError(
        "Mã phiên xác thực 2FA không hợp lệ hoặc đã hết hạn",
        401,
        ERROR_CODE.TOKEN_EXPIRED,
      );
    }

    if (payload.purpose !== "2FA_VERIFICATION" || !payload.id) {
      throw new AppError(
        "Token xác thực 2FA không đúng mục đích",
        401,
        ERROR_CODE.TOKEN_INVALID,
      );
    }

    const tokenKey = buildTempTokenKey(payload, data.tempToken);
    if (await isTempTokenConsumed(tokenKey)) {
      throw new AppError(
        "Mã phiên xác thực 2FA đã được sử dụng hoặc không còn hiệu lực",
        401,
        ERROR_CODE.TOKEN_INVALID,
      );
    }

    const user = await this.repository.findById(payload.id);
    if (
      !user ||
      !user.isActive ||
      !user.twoFactorEnabled ||
      !user.twoFactorSecret
    ) {
      throw new AppError(
        "Tài khoản không khả dụng hoặc chưa kích hoạt 2FA",
        400,
        ERROR_CODE.INVALID_CREDENTIALS,
      );
    }

    // SEC-08 Fix: Kiểm tra trạng thái khóa tài khoản trước khi kiểm tra mã 2FA
    if (user.lockedUntil && user.lockedUntil > new Date()) {
      const remainingMinutes = Math.max(
        1,
        Math.ceil((user.lockedUntil.getTime() - Date.now()) / (60 * 1000)),
      );
      throw new AppError(
        `Tài khoản đã bị tạm khóa do nhập sai mã xác thực quá nhiều lần. Vui lòng thử lại sau ${remainingMinutes} phút hoặc đặt lại mật khẩu.`,
        423,
        ERROR_CODE.ACCOUNT_LOCKED,
      );
    }

    const cleanCode = data.code.trim();
    let isCodeValid = false;

    // 1. Thử xác thực như mã TOTP 6 số (single-use trong cửa sổ thời gian)
    if (/^\d{6}$/.test(cleanCode)) {
      const decryptedSecret = decryptSecret(user.twoFactorSecret);
      isCodeValid = await verifyAndClaimTotp(user.id, decryptedSecret, cleanCode);
    }

    // 2. Nếu không khớp TOTP, thử kiểm tra Backup Code (xxxx-xxxx)
    if (
      !isCodeValid &&
      user.twoFactorBackupCodes &&
      Array.isArray(user.twoFactorBackupCodes)
    ) {
      const formattedCode = cleanCode.toUpperCase();
      const hashedInput = hashToken(formattedCode);
      if (typeof this.repository.consumeBackupCodeAtomic === "function") {
        isCodeValid = await this.repository.consumeBackupCodeAtomic(
          user.id,
          hashedInput,
        );
      } else {
        const backupCodes = user.twoFactorBackupCodes as string[];
        const matchIndex = backupCodes.findIndex((storedHash) => {
          const bufInput = Buffer.from(hashedInput, "utf8");
          const bufStored = Buffer.from(storedHash, "utf8");
          return (
            bufInput.length === bufStored.length &&
            crypto.timingSafeEqual(bufInput, bufStored)
          );
        });

        if (matchIndex !== -1) {
          isCodeValid = true;
          const remainingBackupCodes = [...backupCodes];
          remainingBackupCodes.splice(matchIndex, 1);
          await this.repository.updateBackupCodes(user.id, remainingBackupCodes);
        }
      }
    }

    if (!isCodeValid) {
      await this.recordFailedVerificationAttempt(user, {
        errorCode: ERROR_CODE.TWO_FACTOR_INVALID_CODE,
        invalidMessage: "Mã xác thực 2FA hoặc mã dự phòng không chính xác",
        trigger: "2FA",
        metadata,
      });
    }

    // Đánh dấu tempToken đã được tiêu thụ (single-use, chống replay attack trong TTL 5 phút)
    const tempTokenExpiresAtMs =
      typeof payload.exp === "number"
        ? payload.exp * 1000
        : Date.now() + 5 * 60 * 1000;
    if (!(await tryConsumeTempToken(tokenKey, tempTokenExpiresAtMs))) {
      throw new AppError(
        "Mã phiên xác thực 2FA đã được sử dụng hoặc không còn hiệu lực",
        401,
        ERROR_CODE.TOKEN_INVALID,
      );
    }

    // SEC-08 Fix: Reset số lần thử sai và xóa cờ tạm khóa khi xác thực 2FA thành công
    await this.resetLockoutIfNeeded(user);

    let authResult: LoginResponseDto;
    if (this.issueTokens) {
      authResult = await this.issueTokens(user, metadata);
    } else {
      let userPermissions: string[] = [];
      try {
        if (user.role.name === "ADMIN") {
          userPermissions = Object.values(PERMISSIONS);
        } else if (user.roleId) {
          const permsSet = await permissionCacheService.getRolePermissions(
            user.roleId,
          );
          userPermissions = Array.from(permsSet);
        }
      } catch {
        if (user.role.name === "ADMIN") {
          userPermissions = Object.values(PERMISSIONS);
        }
      }

      const userSiteIds = Array.isArray(user.siteIds) ? user.siteIds : [];
      const userSiteId = userSiteIds.length > 0 ? userSiteIds[0] : null;

      const tokenPayload = {
        id: user.id,
        email: user.email,
        role: user.role.name,
        roleId: user.roleId,
        siteId: userSiteId,
        siteIds: userSiteIds,
        permissions: userPermissions,
        mustChangePassword: user.mustChangePassword ?? false,
        purpose: JWT_PURPOSE.ACCESS,
      };

      const accessToken = jwtKeyService.signAccessToken(tokenPayload);

      const refreshToken = jwt.sign(
        { ...tokenPayload, purpose: JWT_PURPOSE.REFRESH, jti: crypto.randomUUID() },
        jwtConfig.refreshSecret,
        { expiresIn: jwtConfig.refreshExpiresIn as jwt.SignOptions["expiresIn"] },
      );

      const decoded = jwt.decode(refreshToken) as { exp: number };
      const expiresAt = new Date(decoded.exp * 1000);
      await this.repository.saveRefreshToken(
        user.id,
        refreshToken,
        expiresAt,
        metadata?.userAgent,
        metadata?.ipAddress,
      );

      if (metadata?.userAgent) {
        const deviceHash = generateDeviceHash(metadata.userAgent);
        const parsedDevice = parseUserAgent(metadata.userAgent);
        const existingDevice =
          typeof this.repository.findUserDevice === "function"
            ? await this.repository.findUserDevice(user.id, deviceHash)
            : null;
        if (!existingDevice && typeof this.repository.upsertUserDevice === "function") {
          await this.repository.upsertUserDevice({
            userId: user.id,
            deviceHash,
            deviceName: parsedDevice,
            ipAddress: metadata.ipAddress,
          });
        } else if (typeof this.repository.updateUserDeviceLastLogin === "function") {
          await this.repository.updateUserDeviceLastLogin(
            user.id,
            deviceHash,
            metadata.ipAddress,
          );
        }
      }

      authResult = {
        accessToken,
        refreshToken,
        user: {
          id: user.id,
          email: user.email,
          fullName: user.fullName,
          role: user.role.name,
          roleId: user.roleId,
          siteId: userSiteId,
          siteIds: userSiteIds,
          permissions: userPermissions,
          mustChangePassword: user.mustChangePassword ?? false,
        },
      };
    }

    await this.repository.createAuditLog({
      actorId: user.id,
      action: AUDIT_ACTION.VERIFY_2FA_LOGIN,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: user.id,
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });

    return authResult;
  }

  async disable2FA(
    userId: string,
    data: Disable2FADto,
    metadata?: {
      ipAddress?: string;
      userAgent?: string;
      currentRefreshToken?: string;
    },
  ): Promise<void> {
    const user = await this.repository.findById(userId);
    if (!user) {
      throw new AppError("User not found", 404, ERROR_CODE.NOT_FOUND);
    }

    this.assertNotLockedOut(user.lockedUntil);

    if (!user.twoFactorEnabled || !user.twoFactorSecret) {
      throw new AppError(
        "Xác thực 2 bước chưa được kích hoạt",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (user.password) {
      if (!data.password) {
        throw new AppError(
          "Mật khẩu hiện tại là bắt buộc",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
      const isPasswordValid = await bcrypt.compare(
        data.password,
        user.password,
      );
      if (!isPasswordValid) {
        await this.recordFailedVerificationAttempt(user, {
          errorCode: ERROR_CODE.INVALID_CREDENTIALS,
          invalidMessage: "Mật khẩu hiện tại không chính xác",
          trigger: "DISABLE_2FA_PASSWORD",
          metadata,
        });
      }
    }

    const cleanCode = data.code.trim();
    let isCodeValid = false;

    if (/^\d{6}$/.test(cleanCode)) {
      const decryptedSecret = decryptSecret(user.twoFactorSecret);
      isCodeValid = await verifyAndClaimTotp(user.id, decryptedSecret, cleanCode);
    }

    if (
      !isCodeValid &&
      user.twoFactorBackupCodes &&
      Array.isArray(user.twoFactorBackupCodes)
    ) {
      const formattedCode = cleanCode.toUpperCase();
      const hashedInput = hashToken(formattedCode);
      if (typeof this.repository.consumeBackupCodeAtomic === "function") {
        isCodeValid = await this.repository.consumeBackupCodeAtomic(
          user.id,
          hashedInput,
        );
      } else {
        const backupCodes = user.twoFactorBackupCodes as string[];
        const matchIndex = backupCodes.findIndex((storedHash) => {
          const bufInput = Buffer.from(hashedInput, "utf8");
          const bufStored = Buffer.from(storedHash, "utf8");
          return (
            bufInput.length === bufStored.length &&
            crypto.timingSafeEqual(bufInput, bufStored)
          );
        });

        if (matchIndex !== -1) {
          isCodeValid = true;
          const remainingBackupCodes = [...backupCodes];
          remainingBackupCodes.splice(matchIndex, 1);
          await this.repository.updateBackupCodes(user.id, remainingBackupCodes);
        }
      }
    }

    if (!isCodeValid) {
      await this.recordFailedVerificationAttempt(user, {
        errorCode: ERROR_CODE.TWO_FACTOR_INVALID_CODE,
        invalidMessage: "Mã xác thực 2FA hoặc mã dự phòng không chính xác",
        trigger: "DISABLE_2FA_CODE",
        metadata,
      });
    }

    await this.resetLockoutIfNeeded(user);

    // Tắt 2FA và thu hồi toàn bộ phiên đăng nhập khác trong cùng transaction nguyên tử
    if (
      typeof this.repository.disable2FAAndRevokeOtherSessions === "function"
    ) {
      await this.repository.disable2FAAndRevokeOtherSessions(
        userId,
        metadata?.currentRefreshToken,
      );
    } else {
      await this.repository.disable2FA(userId);
      await this.repository.revokeOtherSessions(
        userId,
        metadata?.currentRefreshToken,
      );
    }
    permissionCacheService.invalidateUser(userId);

    await this.repository.createAuditLog({
      actorId: userId,
      action: AUDIT_ACTION.DISABLE_2FA,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: userId,
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });
  }

  async regenerateBackupCodes(
    userId: string,
    data: RegenerateBackupCodesDto,
    metadata?: { ipAddress?: string; userAgent?: string },
  ): Promise<Enable2FAResponseDto> {
    const user = await this.repository.findById(userId);
    if (!user) {
      throw new AppError("User not found", 404, ERROR_CODE.NOT_FOUND);
    }

    this.assertNotLockedOut(user.lockedUntil);

    if (!user.twoFactorEnabled || !user.twoFactorSecret) {
      throw new AppError(
        "Xác thực 2 bước chưa được kích hoạt",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (user.password) {
      if (!data.password) {
        throw new AppError(
          "Mật khẩu hiện tại là bắt buộc",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
      const isPasswordValid = await bcrypt.compare(
        data.password,
        user.password,
      );
      if (!isPasswordValid) {
        await this.recordFailedVerificationAttempt(user, {
          errorCode: ERROR_CODE.INVALID_CREDENTIALS,
          invalidMessage: "Mật khẩu hiện tại không chính xác",
          trigger: "REGENERATE_BACKUP_PASSWORD",
          metadata,
        });
      }
    }

    const cleanCode = data.code.trim();
    if (!/^\d{6}$/.test(cleanCode)) {
      throw new AppError(
        "Cần cung cấp mã TOTP 6 chữ số từ ứng dụng xác thực để tái tạo mã dự phòng",
        400,
        ERROR_CODE.TWO_FACTOR_INVALID_CODE,
      );
    }

    const decryptedSecret = decryptSecret(user.twoFactorSecret);
    const isCodeValid = await verifyAndClaimTotp(user.id, decryptedSecret, cleanCode);

    if (!isCodeValid) {
      await this.recordFailedVerificationAttempt(user, {
        errorCode: ERROR_CODE.TWO_FACTOR_INVALID_CODE,
        invalidMessage: "Mã xác thực TOTP không chính xác hoặc đã hết hạn",
        trigger: "REGENERATE_BACKUP_CODE",
        metadata,
      });
    }

    await this.resetLockoutIfNeeded(user);

    const { plainCodes, hashedCodes } = generateBackupCodes(8);
    await this.repository.updateBackupCodes(userId, hashedCodes);

    await this.repository.createAuditLog({
      actorId: userId,
      action: AUDIT_ACTION.REGENERATE_2FA_BACKUP_CODES,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: userId,
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });

    return { backupCodes: plainCodes };
  }
}
