import crypto from "crypto";
import { Prisma } from "@prisma/client";
import {
  prisma,
  DEFAULT_TRANSACTION_OPTIONS,
} from "../../database/prisma.client";
import { ROLES } from "../../common/constants/role.constant";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import {
  VERIFICATION_TOKEN_TYPE,
  VerificationTokenType,
} from "../../common/constants/verification-token.constant";
import { hashToken } from "../../common/helpers/crypto.helper";

export class AuthRepository {
  findByEmail(email: string) {
    return prisma.user.findFirst({
      where: {
        email: { equals: email.trim(), mode: "insensitive" },
        deletedAt: null,
      },
      include: { role: true },
    });
  }

  findById(id: string) {
    return prisma.user.findFirst({
      where: { id, deletedAt: null },
      include: { role: true },
    });
  }

  findProfileById(id: string) {
    return prisma.user.findFirst({
      where: { id, deletedAt: null },
      select: {
        id: true,
        email: true,
        fullName: true,
        avatarUrl: true,
        phoneNumber: true,
        isActive: true,
        twoFactorEnabled: true,
        mustChangePassword: true,
        createdAt: true,
        roleId: true,
        siteIds: true,
        role: {
          select: {
            id: true,
            name: true,
          },
        },
      },
    });
  }

  async saveRefreshToken(
    userId: string,
    token: string,
    expiresAt: Date,
    userAgent?: string,
    ipAddress?: string,
  ) {
    return prisma.refreshToken.create({
      data: {
        userId,
        token: hashToken(token), // Lưu hash, không lưu plain-text
        expiresAt,
        userAgent,
        ipAddress,
      },
    });
  }

  async findRefreshToken(token: string) {
    return prisma.refreshToken.findUnique({
      where: { token: hashToken(token) },
    });
  }

  async deleteRefreshToken(token: string) {
    return prisma.refreshToken.deleteMany({
      where: { token: hashToken(token) },
    });
  }

  async findBySocial(provider: string, providerUserId: string) {
    const socialAccount = await prisma.userSocial.findUnique({
      where: {
        provider_providerUserId: {
          provider,
          providerUserId,
        },
      },
      include: {
        user: {
          include: { role: true },
        },
      },
    });
    return socialAccount?.user || null;
  }

  async createSocialUser(data: {
    email?: string;
    fullName?: string;
    avatarUrl?: string;
    roleId: string;
    provider: string;
    providerUserId: string;
  }) {
    return prisma.user.create({
      data: {
        email: data.email,
        fullName: data.fullName,
        avatarUrl: data.avatarUrl,
        roleId: data.roleId,
        isActive: true, // Social users are active immediately
        emailVerifiedAt: new Date(),
        socialAccounts: {
          create: {
            provider: data.provider,
            providerUserId: data.providerUserId,
          },
        },
      },
      include: { role: true },
    });
  }

  async linkSocialAccount(
    userId: string,
    provider: string,
    providerUserId: string,
  ) {
    return prisma.userSocial.create({
      data: {
        userId,
        provider,
        providerUserId,
      },
    });
  }

  async linkAndActivateSocialUser(
    userId: string,
    provider: string,
    providerUserId: string,
    options?: { clearPassword?: boolean },
  ) {
    return prisma.$transaction(async (tx) => {
      await tx.userSocial.create({
        data: {
          userId,
          provider,
          providerUserId,
        },
      });
      await tx.verificationToken.deleteMany({
        where: {
          userId,
          type: VERIFICATION_TOKEN_TYPE.EMAIL_VERIFICATION,
        },
      });
      return tx.user.update({
        where: { id: userId },
        data: {
          isActive: true,
          emailVerifiedAt: new Date(),
          ...(options?.clearPassword ? { password: null } : {}),
        },
        include: { role: true },
      });
    }, DEFAULT_TRANSACTION_OPTIONS);
  }

  async getUserSocialAccounts(userId: string) {
    return prisma.userSocial.findMany({
      where: { userId },
      select: {
        id: true,
        provider: true,
        providerUserId: true,
        createdAt: true,
      },
      orderBy: { createdAt: "desc" },
    });
  }

  async findUserSocialByProvider(userId: string, provider: string) {
    return prisma.userSocial.findFirst({
      where: { userId, provider },
    });
  }

  async unlinkSocialAccount(userId: string, provider: string) {
    return prisma.userSocial.deleteMany({
      where: { userId, provider },
    });
  }

  async countUserSocialAccounts(userId: string): Promise<number> {
    return prisma.userSocial.count({
      where: { userId },
    });
  }

  async createVerificationToken(
    userId: string,
    token: string,
    expiresAt: Date,
    afterCreate?: (tx: Prisma.TransactionClient) => Promise<void>,
  ) {
    return prisma.$transaction(async (tx) => {
      await tx.verificationToken.deleteMany({
        where: { userId, type: VERIFICATION_TOKEN_TYPE.EMAIL_VERIFICATION },
      });
      const created = await tx.verificationToken.create({
        data: {
          userId,
          token: hashToken(token), // Lưu hash
          type: VERIFICATION_TOKEN_TYPE.EMAIL_VERIFICATION,
          expiresAt,
        },
      });
      if (afterCreate) {
        await afterCreate(tx);
      }
      return created;
    }, DEFAULT_TRANSACTION_OPTIONS);
  }

  async findVerificationToken(token: string) {
    return prisma.verificationToken.findUnique({
      where: { token: hashToken(token) },
      include: { user: true },
    });
  }

  async findActiveVerificationTokenByUserId(
    userId: string,
    type: string = VERIFICATION_TOKEN_TYPE.EMAIL_VERIFICATION,
  ) {
    return prisma.verificationToken.findFirst({
      where: {
        userId,
        type,
        expiresAt: { gt: new Date() },
      },
      orderBy: { createdAt: "desc" },
    });
  }

  async activateUser(userId: string) {
    return prisma.user.update({
      where: { id: userId },
      data: { isActive: true, emailVerifiedAt: new Date() },
    });
  }

  async activateUserAndClearPassword(userId: string) {
    return prisma.user.update({
      where: { id: userId },
      data: { isActive: true, emailVerifiedAt: new Date(), password: null },
    });
  }

  async deleteVerificationToken(tokenId: string) {
    return prisma.verificationToken.delete({
      where: { id: tokenId },
    });
  }

  async findRoleByName(name: string) {
    return prisma.role.findUnique({
      where: { name },
    });
  }

  async createUser(data: {
    email: string;
    passwordHash: string;
    fullName?: string;
    roleId: string;
    isActive: boolean;
  }) {
    return prisma.user.create({
      data: {
        email: data.email,
        password: data.passwordHash,
        fullName: data.fullName,
        roleId: data.roleId,
        isActive: data.isActive,
        emailVerifiedAt: data.isActive ? new Date() : null,
      },
    });
  }

  async findByPhone(phoneNumber: string) {
    return prisma.user.findFirst({
      where: { phoneNumber, deletedAt: null },
    });
  }

  async updateProfile(
    userId: string,
    data: { fullName?: string; avatarUrl?: string | null; phoneNumber?: string | null },
  ) {
    return prisma.user.update({
      where: { id: userId },
      data,
    });
  }

  async updatePassword(userId: string, passwordHash: string) {
    return prisma.user.update({
      where: { id: userId },
      data: {
        password: passwordHash,
        mustChangePassword: false,
        failedLoginAttempts: 0,
        lockedUntil: null,
      },
    });
  }

  async softDelete(userId: string, adminId: string) {
    return prisma.$transaction([
      prisma.user.update({
        where: { id: userId },
        data: {
          deletedAt: new Date(),
          deletedBy: adminId,
          isActive: false,
        },
      }),
      prisma.refreshToken.deleteMany({
        where: { userId },
      }),
    ]);
  }

  async createPasswordResetToken(
    userId: string,
    token: string,
    expiresAt: Date,
    afterCreate?: (tx: Prisma.TransactionClient) => Promise<void>,
  ) {
    return prisma.$transaction(async (tx) => {
      await tx.passwordResetToken.deleteMany({
        where: { userId },
      });
      const created = await tx.passwordResetToken.create({
        data: {
          userId,
          token: hashToken(token), // Lưu hash
          expiresAt,
        },
      });
      if (afterCreate) {
        await afterCreate(tx);
      }
      return created;
    }, DEFAULT_TRANSACTION_OPTIONS);
  }

  async findPasswordResetToken(token: string) {
    return prisma.passwordResetToken.findUnique({
      where: { token: hashToken(token) },
      include: { user: true },
    });
  }

  async findRecentPasswordResetToken(
    userId: string,
    withinSeconds: number = 60,
  ) {
    const threshold = new Date(Date.now() - withinSeconds * 1000);
    return prisma.passwordResetToken.findFirst({
      where: {
        userId,
        createdAt: { gte: threshold },
      },
    });
  }

  async deletePasswordResetToken(tokenId: string) {
    return prisma.passwordResetToken.delete({
      where: { id: tokenId },
    });
  }

  async findUserDevice(userId: string, deviceHash: string) {
    return prisma.userDevice.findUnique({
      where: {
        userId_deviceHash: {
          userId,
          deviceHash,
        },
      },
    });
  }

  async upsertUserDevice(data: {
    userId: string;
    deviceHash: string;
    deviceName: string;
    ipAddress?: string;
  }) {
    return prisma.userDevice.upsert({
      where: {
        userId_deviceHash: {
          userId: data.userId,
          deviceHash: data.deviceHash,
        },
      },
      update: {
        ipAddress: data.ipAddress,
        lastLoginAt: new Date(),
      },
      create: {
        userId: data.userId,
        deviceHash: data.deviceHash,
        deviceName: data.deviceName,
        ipAddress: data.ipAddress,
      },
    });
  }

  async updateUserDeviceLastLogin(
    userId: string,
    deviceHash: string,
    ipAddress?: string,
  ) {
    return prisma.userDevice.update({
      where: {
        userId_deviceHash: {
          userId,
          deviceHash,
        },
      },
      data: {
        ipAddress,
        lastLoginAt: new Date(),
      },
    });
  }

  async findSessionsByUserId(userId: string) {
    return prisma.refreshToken.findMany({
      where: {
        userId,
        expiresAt: { gt: new Date() },
      },
      orderBy: { createdAt: "desc" },
    });
  }

  async findSessionById(userId: string, sessionId: string) {
    return prisma.refreshToken.findFirst({
      where: { id: sessionId, userId },
    });
  }

  async deleteSessionById(userId: string, sessionId: string) {
    return prisma.refreshToken.deleteMany({
      where: { id: sessionId, userId },
    });
  }

  async rotateRefreshToken(
    userId: string,
    oldToken: string,
    newToken: string,
    expiresAt: Date,
    userAgent?: string,
    ipAddress?: string,
  ): Promise<{ rotated: boolean; reason?: "EXPIRED" | "REUSED" }> {
    const hashedOldToken = hashToken(oldToken);
    const hashedNewToken = hashToken(newToken);
    return prisma.$transaction(async (tx) => {
      const existing = await tx.refreshToken.findUnique({
        where: { token: hashedOldToken },
      });

      if (!existing) {
        // Automatic Token Family Invalidation (RFC 6819):
        // If an already rotated/revoked refresh token is re-sent, invalidate all active tokens for this user
        await tx.refreshToken.deleteMany({ where: { userId } });
        return { rotated: false, reason: "REUSED" };
      }

      if (existing.expiresAt < new Date()) {
        await tx.refreshToken.deleteMany({ where: { id: existing.id } });
        return { rotated: false, reason: "EXPIRED" };
      }

      const deleted = await tx.refreshToken.deleteMany({
        where: { id: existing.id },
      });
      if (deleted.count === 0) {
        await tx.refreshToken.deleteMany({ where: { userId } });
        return { rotated: false, reason: "REUSED" };
      }

      await tx.refreshToken.create({
        data: {
          userId,
          token: hashedNewToken,
          expiresAt,
          userAgent,
          ipAddress,
        },
      });

      return { rotated: true };
    }, DEFAULT_TRANSACTION_OPTIONS);
  }

  /**
   * Atomically increment failedLoginAttempts in DB and set lockedUntil when threshold is reached.
   */
  async recordFailedLoginAttempt(
    userId: string,
    maxAttempts = 5,
    lockoutDurationMs = 15 * 60 * 1000,
  ): Promise<{ failedLoginAttempts: number; lockedUntil: Date | null }> {
    const lockUntilCandidate = new Date(Date.now() + lockoutDurationMs);
    const rows = await prisma.$queryRaw<
      Array<{ failed_login_attempts: number; locked_until: Date | null }>
    >`
      UPDATE "users"
      SET
        "failed_login_attempts" = CASE
          WHEN "locked_until" IS NOT NULL AND "locked_until" <= NOW() THEN 1
          ELSE COALESCE("failed_login_attempts", 0) + 1
        END,
        "locked_until" = CASE
          WHEN (
            CASE
              WHEN "locked_until" IS NOT NULL AND "locked_until" <= NOW() THEN 1
              ELSE COALESCE("failed_login_attempts", 0) + 1
            END
          ) >= ${maxAttempts}::int
          THEN ${lockUntilCandidate}::timestamptz
          ELSE NULL
        END,
        "updated_at" = NOW()
      WHERE "id" = ${userId}::uuid AND "deleted_at" IS NULL
      RETURNING "failed_login_attempts", "locked_until"
    `;
    const row = rows[0];
    if (!row) {
      return { failedLoginAttempts: 0, lockedUntil: null };
    }
    return {
      failedLoginAttempts: Number(row.failed_login_attempts),
      lockedUntil: row.locked_until,
    };
  }

  /**
   * Atomically verify and consume a single-use 2FA backup code under a row lock (SELECT ... FOR UPDATE).
   */
  async consumeBackupCodeAtomic(
    userId: string,
    hashedInput: string,
  ): Promise<boolean> {
    return prisma.$transaction(async (tx) => {
      const rows = await tx.$queryRaw<
        Array<{ two_factor_backup_codes: unknown }>
      >`
        SELECT "two_factor_backup_codes"
        FROM "users"
        WHERE "id" = ${userId}::uuid AND "deleted_at" IS NULL
        FOR UPDATE
      `;
      const rawCodes = rows[0]?.two_factor_backup_codes;
      if (!Array.isArray(rawCodes)) {
        return false;
      }
      const backupCodes = rawCodes.map((c) => String(c));
      const bufInput = Buffer.from(hashedInput, "utf8");
      const matchIndex = backupCodes.findIndex((storedHash) => {
        const bufStored = Buffer.from(storedHash, "utf8");
        return (
          bufInput.length === bufStored.length &&
          crypto.timingSafeEqual(bufInput, bufStored)
        );
      });
      if (matchIndex === -1) {
        return false;
      }
      const remainingBackupCodes = [...backupCodes];
      remainingBackupCodes.splice(matchIndex, 1);
      await tx.user.update({
        where: { id: userId },
        data: {
          twoFactorBackupCodes: remainingBackupCodes,
        },
      });
      return true;
    }, DEFAULT_TRANSACTION_OPTIONS);
  }

  async updatePasswordAndRevokeTokens(userId: string, passwordHash: string) {
    return prisma.$transaction([
      prisma.user.update({
        where: { id: userId },
        data: {
          password: passwordHash,
          mustChangePassword: false,
          failedLoginAttempts: 0,
          lockedUntil: null,
        },
      }),
      prisma.refreshToken.deleteMany({
        where: { userId },
      }),
    ]);
  }

  async registerUserWithVerification(
    userData: {
      email: string;
      passwordHash: string;
      fullName?: string | null;
      roleId: string;
      isActive: boolean;
      phoneNumber?: string | null;
    },
    token: string,
    expiresAt: Date,
    afterCreate?: (
      tx: Prisma.TransactionClient,
      user: { id: string; email: string | null; fullName: string | null },
    ) => Promise<void>,
  ) {
    return prisma.$transaction(async (tx) => {
      const user = await tx.user.create({
        data: {
          email: userData.email,
          password: userData.passwordHash,
          fullName: userData.fullName,
          phoneNumber: userData.phoneNumber,
          roleId: userData.roleId,
          isActive: userData.isActive,
          emailVerifiedAt: userData.isActive ? new Date() : null,
        },
      });
      await tx.verificationToken.create({
        data: {
          userId: user.id,
          token: hashToken(token), // Lưu hash
          expiresAt,
        },
      });
      if (afterCreate) {
        await afterCreate(tx, user);
      }
      return user;
    }, DEFAULT_TRANSACTION_OPTIONS);
  }

  async activateUserAndDeleteToken(userId: string, tokenId: string) {
    return prisma.$transaction([
      prisma.user.update({
        where: { id: userId },
        data: { isActive: true, emailVerifiedAt: new Date() },
      }),
      prisma.verificationToken.delete({
        where: { id: tokenId },
      }),
    ]);
  }

  async resetPasswordAndRevokeTokens(
    userId: string,
    passwordHash: string,
    tokenId: string,
  ) {
    return prisma.$transaction([
      prisma.user.update({
        where: { id: userId },
        data: {
          password: passwordHash,
          mustChangePassword: false,
          failedLoginAttempts: 0,
          lockedUntil: null,
        },
      }),
      prisma.passwordResetToken.delete({
        where: { id: tokenId },
      }),
      prisma.refreshToken.deleteMany({
        where: { userId },
      }),
    ]);
  }

  async updateLockout(
    userId: string,
    data: { failedLoginAttempts: number; lockedUntil: Date | null },
  ) {
    return prisma.user.update({
      where: { id: userId },
      data,
    });
  }

  async deleteOtherSessions(userId: string, currentToken?: string) {
    return this.revokeOtherSessions(userId, currentToken);
  }

  /**
   * Đếm số lượng người dùng đang hoạt động có vai trò Quản trị viên hệ thống (mặc định ROLES.ADMIN).
   * Khắc phục SEC-06: Chỉ đếm tài khoản mang vai trò Admin thực tế, không tính gộp các vai trò
   * ủy quyền (Operator) để đảm bảo hàng rào Anti-lockout bảo vệ Admin duy nhất không bị vượt qua.
   */
  async countActiveAdmins(roleName: string = ROLES.ADMIN): Promise<number> {
    const adminRole = await prisma.role.findUnique({
      where: { name: roleName },
      select: { id: true },
    });

    if (!adminRole) {
      return 0;
    }

    return prisma.user.count({
      where: {
        roleId: adminRole.id,
        isActive: true,
        deletedAt: null,
      },
    });
  }

  async createDeactivationToken(
    userId: string,
    token: string,
    expiresAt: Date,
    afterCreate?: (tx: Prisma.TransactionClient) => Promise<void>,
  ) {
    const hashedToken = hashToken(`deactivate:${token}`);
    return prisma.$transaction(async (tx) => {
      await tx.verificationToken.deleteMany({
        where: { userId, type: VERIFICATION_TOKEN_TYPE.DEACTIVATION },
      });
      const created = await tx.verificationToken.create({
        data: {
          userId,
          token: hashedToken,
          type: VERIFICATION_TOKEN_TYPE.DEACTIVATION,
          expiresAt,
        },
      });
      if (afterCreate) {
        await afterCreate(tx);
      }
      return created;
    }, DEFAULT_TRANSACTION_OPTIONS);
  }

  async findDeactivationToken(token: string) {
    const hashedToken = hashToken(`deactivate:${token}`);
    return prisma.verificationToken.findUnique({
      where: { token: hashedToken },
      include: {
        user: {
          include: { role: true },
        },
      },
    });
  }

  /**
   * Tự vô hiệu hóa tài khoản: Tombstone SEC-20 (giải phóng unique email/phone), thu hồi phiên
   * và gỡ liên kết mạng xã hội để người dùng có thể đăng ký / đăng nhập Google lại từ đầu.
   */
  async deactivateUserAndRevokeSessions(
    userId: string,
    tokenId: string,
    tombstone?: { email?: string | null; phoneNumber?: string | null },
  ) {
    return prisma.$transaction([
      prisma.user.update({
        where: { id: userId },
        data: {
          isActive: false,
          deletedAt: new Date(),
          deletedBy: userId,
          email:
            tombstone?.email !== undefined
              ? tombstone.email
              : `deleted_${Date.now()}_${userId}@tombstone.local`,
          phoneNumber:
            tombstone?.phoneNumber !== undefined ? tombstone.phoneNumber : null,
        },
      }),
      prisma.refreshToken.deleteMany({
        where: { userId },
      }),
      prisma.userSocial.deleteMany({
        where: { userId },
      }),
      prisma.verificationToken.delete({
        where: { id: tokenId },
      }),
    ]);
  }

  createAuditLog(data: {
    actorId?: string;
    action: string;
    targetType: string;
    targetId: string;
    details?: Record<string, unknown> | null;
    ipAddress?: string;
    userAgent?: string;
  }) {
    return prisma.auditLog.create({
      data: {
        actorId: data.actorId,
        action: data.action,
        targetType: data.targetType,
        targetId: data.targetId,
        details: (data.details ?? undefined) as
          Prisma.InputJsonValue | undefined,
        ipAddress: data.ipAddress,
        userAgent: data.userAgent,
      },
    });
  }

  async savePendingTwoFactorSecret(userId: string, encryptedSecret: string) {
    return prisma.user.update({
      where: { id: userId },
      data: {
        twoFactorSecret: encryptedSecret,
      },
    });
  }

  async enable2FA(
    userId: string,
    encryptedSecret: string,
    hashedBackupCodes: string[],
  ) {
    return prisma.user.update({
      where: { id: userId },
      data: {
        twoFactorEnabled: true,
        twoFactorSecret: encryptedSecret,
        twoFactorBackupCodes: hashedBackupCodes,
      },
    });
  }

  async disable2FA(userId: string) {
    return prisma.user.update({
      where: { id: userId },
      data: {
        twoFactorEnabled: false,
        twoFactorSecret: null,
        twoFactorBackupCodes: Prisma.DbNull,
      },
    });
  }

  async enable2FAAndRevokeOtherSessions(
    userId: string,
    encryptedSecret: string,
    hashedBackupCodes: string[],
    currentRefreshToken?: string,
  ) {
    return prisma.$transaction(async (tx) => {
      const user = await tx.user.update({
        where: { id: userId },
        data: {
          twoFactorEnabled: true,
          twoFactorSecret: encryptedSecret,
          twoFactorBackupCodes: hashedBackupCodes,
        },
      });

      if (currentRefreshToken) {
        const hashedCurrentToken = hashToken(currentRefreshToken);
        await tx.refreshToken.deleteMany({
          where: {
            userId,
            NOT: {
              token: hashedCurrentToken,
            },
          },
        });
      } else {
        const latestSession = await tx.refreshToken.findFirst({
          where: { userId },
          orderBy: { createdAt: "desc" },
          select: { id: true },
        });

        if (latestSession) {
          await tx.refreshToken.deleteMany({
            where: {
              userId,
              id: { not: latestSession.id },
            },
          });
        }
      }

      return user;
    }, DEFAULT_TRANSACTION_OPTIONS);
  }

  async disable2FAAndRevokeOtherSessions(
    userId: string,
    currentRefreshToken?: string,
  ) {
    return prisma.$transaction(async (tx) => {
      const user = await tx.user.update({
        where: { id: userId },
        data: {
          twoFactorEnabled: false,
          twoFactorSecret: null,
          twoFactorBackupCodes: Prisma.DbNull,
        },
      });

      if (currentRefreshToken) {
        const hashedCurrentToken = hashToken(currentRefreshToken);
        await tx.refreshToken.deleteMany({
          where: {
            userId,
            NOT: {
              token: hashedCurrentToken,
            },
          },
        });
      } else {
        const latestSession = await tx.refreshToken.findFirst({
          where: { userId },
          orderBy: { createdAt: "desc" },
          select: { id: true },
        });

        if (latestSession) {
          await tx.refreshToken.deleteMany({
            where: {
              userId,
              id: { not: latestSession.id },
            },
          });
        }
      }

      return user;
    }, DEFAULT_TRANSACTION_OPTIONS);
  }

  async updateBackupCodes(userId: string, hashedBackupCodes: string[]) {
    return prisma.user.update({
      where: { id: userId },
      data: {
        twoFactorBackupCodes: hashedBackupCodes,
      },
    });
  }

  async revokeOtherSessions(userId: string, currentRefreshToken?: string) {
    const trimmed =
      typeof currentRefreshToken === "string" ? currentRefreshToken.trim() : "";

    if (trimmed) {
      const hashedCurrentToken = hashToken(trimmed);
      return prisma.refreshToken.deleteMany({
        where: {
          userId,
          NOT: {
            token: hashedCurrentToken,
          },
        },
      });
    }

    const latestSession = await prisma.refreshToken.findFirst({
      where: {
        userId,
        expiresAt: { gt: new Date() },
      },
      orderBy: { createdAt: "desc" },
      select: { id: true },
    });

    if (latestSession) {
      return prisma.refreshToken.deleteMany({
        where: {
          userId,
          id: { not: latestSession.id },
        },
      });
    }

    return { count: 0 };
  }

  async revokeAllUserSessions(userId: string) {
    return prisma.refreshToken.deleteMany({
      where: { userId },
    });
  }
}

export const authRepository = new AuthRepository();
