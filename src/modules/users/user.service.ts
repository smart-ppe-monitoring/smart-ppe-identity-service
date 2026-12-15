import crypto from "node:crypto";
import bcrypt from "bcryptjs";
import { UserRepository } from "./user.repository";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import {
  AUDIT_ACTION,
  AUDIT_TARGET_TYPE,
} from "../../common/constants/audit-log.constant";
import { ROLES } from "../../common/constants/role.constant";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import {
  calculatePaginationSkip,
  formatPaginationMeta,
} from "../../common/helpers/pagination.helper";
import { parseUserAgent } from "../../common/helpers/user-agent.helper";
import { permissionCacheService } from "../../common/services/permission-cache.service";
import {
  UserQueryDto,
  UserSummaryDto,
  CreateUserDto,
  UpdateUserDto,
  AdminResetPasswordDto,
  AdminResetPasswordResponseDto,
  SiteStaffItemDto,
} from "./user.dto";
import {
  eventBus,
  EventBusService,
} from "../../common/services/event-bus.service";
import { EVENT_NAMES } from "../../common/constants/event.constant";
import { WEBHOOK_EVENTS } from "../../common/constants/integration.constant";
import { R2Service } from "../../common/services/r2.service";
import { envConfig } from "../../config/env.config";
import { integrationService } from "../integration/integration.service";
import { tokenRevocationService } from "../../common/services/token-revocation.service";
import { siteServiceClient, SiteServiceClient } from "../../clients/site.client";

const SITE_STAFF_ALLOWED_PERMISSIONS: readonly string[] = [
  PERMISSIONS.PPE_INCIDENT_MANAGE,
  PERMISSIONS.PPE_INCIDENT_REVIEW,
  PERMISSIONS.PPE_INCIDENT_READ,
  PERMISSIONS.USER_READ,
];

const SITE_STAFF_PII_PERMISSIONS: readonly string[] = [
  PERMISSIONS.PPE_INCIDENT_MANAGE,
  PERMISSIONS.PPE_INCIDENT_REVIEW,
  PERMISSIONS.USER_READ,
];

export interface ActorUserContext {
  id?: string;
  roleId?: string | null;
  role?: { name: string } | string | null;
  siteId?: string | null;
  siteIds?: string[];
}

export class UserService {
  private readonly repository: UserRepository;
  private readonly eventBus: EventBusService;
  private readonly r2Service: R2Service;
  private readonly siteClient: SiteServiceClient;

  constructor(
    repository?: UserRepository,
    eventBusService?: EventBusService,
    r2Service?: R2Service,
    siteClient?: SiteServiceClient,
  ) {
    this.repository = repository || new UserRepository();
    this.eventBus = eventBusService || eventBus;
    this.r2Service = r2Service || new R2Service();
    this.siteClient = siteClient || siteServiceClient;
  }

  private async safeAuditLog(data: {
    actorId?: string;
    action: string;
    targetType: string;
    targetId?: string;
    details?: Record<string, unknown> | null;
    ipAddress?: string;
    userAgent?: string;
  }) {
    if (typeof (this.repository as any)?.createAuditLog === "function") {
      await this.repository.createAuditLog(data);
    }
  }

  private generateStrongTemporaryPassword(length = 16): string {
    const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const lower = "abcdefghijkmnopqrstuvwxyz";
    const digits = "23456789";
    const specials = "!@#$%^&*()-_=+";
    const all = upper + lower + digits + specials;
    const chars = [
      upper[crypto.randomInt(upper.length)],
      lower[crypto.randomInt(lower.length)],
      digits[crypto.randomInt(digits.length)],
      specials[crypto.randomInt(specials.length)],
    ];
    while (chars.length < length) {
      chars.push(all[crypto.randomInt(all.length)]);
    }
    for (let i = chars.length - 1; i > 0; i--) {
      const j = crypto.randomInt(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join("");
  }

  /**
   * Kiểm tra người dùng có giữ vai trò Quản trị viên hệ thống (ROLES.ADMIN) hay không.
   * SEC: Tuyệt đối không suy diễn vai trò Admin từ các quyền ủy quyền như USER_ROLE_ASSIGN
   * hay ROLE_PERMISSION_ASSIGN để ngăn leo thang đặc quyền theo chiều dọc (ID-P0-01).
   */
  async isAdministrativeUser(
    user:
      | {
          roleId?: string | null;
          role?: { name: string } | string | null;
        }
      | null
      | undefined,
  ): Promise<boolean> {
    if (!user) {
      return false;
    }

    let roleName =
      typeof user.role === "string" ? user.role : user.role?.name;

    if (
      !roleName &&
      user.roleId &&
      typeof (this.repository as any).findRoleById === "function"
    ) {
      const role = await (this.repository as any).findRoleById(user.roleId);
      roleName = role?.name;
    }

    return roleName === ROLES.ADMIN;
  }

  async getSummary(currentUser?: ActorUserContext): Promise<UserSummaryDto> {
    if (currentUser) {
      const isAdmin = await this.isAdministrativeUser(currentUser);
      if (!isAdmin) {
        const allowedSiteIds = this.resolveAllowedSiteIds(currentUser);
        if (allowedSiteIds.length === 0) {
          return {
            total: 0,
            active: 0,
            twoFactor: 0,
            locked: 0,
            byRole: {},
          };
        }
        return this.repository.getSummary(allowedSiteIds, {
          excludeRoles: [ROLES.ADMIN],
        });
      }
    }
    return this.repository.getSummary();
  }

  private async assertSharedSiteAccess(
    targetUser: { id?: string; siteIds?: string[] | null },
    currentUser?: ActorUserContext,
  ): Promise<void> {
    if (!currentUser) {
      return;
    }
    const isAdmin = await this.isAdministrativeUser(currentUser);
    if (isAdmin || (currentUser.id && targetUser.id === currentUser.id)) {
      return;
    }
    const allowedSiteIds = this.resolveAllowedSiteIds(currentUser);
    const targetSiteIds = Array.isArray(targetUser.siteIds)
      ? targetUser.siteIds
      : [];
    const hasSharedSite =
      allowedSiteIds.length > 0 &&
      targetSiteIds.some((s: string) => allowedSiteIds.includes(s));
    if (!hasSharedSite) {
      throw new AppError(
        "Bạn không có quyền truy cập người dùng ngoài công trường được phân công",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }
  }

  private resolveSafeOwnedAvatarKey(
    avatarUrl: string | null | undefined,
    userId: string,
  ): string | null {
    if (!avatarUrl || /\.\.|\\|%2e|%2f|%5c/i.test(avatarUrl)) {
      return null;
    }

    let parsed: URL;
    try {
      parsed = new URL(avatarUrl);
    } catch {
      return null;
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }

    const r2ServicePublicBase =
      typeof (this.r2Service as any)?.getPublicBaseUrl === "function"
        ? String((this.r2Service as any).getPublicBaseUrl() || "")
        : "";
    const managedBases = Array.from(
      new Set(
        [envConfig.r2.publicBaseUrl, r2ServicePublicBase]
          .map((base) => (base || "").trim().replace(/\/+$/, ""))
          .filter((base) => base.length > 0),
      ),
    );

    const cleanUrl = `${parsed.origin}${parsed.pathname}`;
    let key: string | null = null;
    if (managedBases.length > 0) {
      const matchedBase = managedBases.find((base) =>
        cleanUrl.startsWith(`${base}/`),
      );
      if (!matchedBase) {
        return null;
      }
      key = cleanUrl.slice(matchedBase.length + 1);
    } else {
      key = parsed.pathname.replace(/^\/+/, "");
    }

    const expectedPrefix = `avatars/${userId}/`;
    if (
      !key ||
      !/^avatars\/[a-f0-9-]+\/\d+\.[a-z]+$/.test(key) ||
      !key.startsWith(expectedPrefix)
    ) {
      return null;
    }

    return key;
  }

  private resolveAllowedSiteIds(currentUser?: {
    siteId?: string | null;
    siteIds?: string[];
  }): string[] {
    if (!currentUser) return [];
    if (Array.isArray(currentUser.siteIds)) {
      return currentUser.siteIds.filter(Boolean);
    }
    if (typeof currentUser.siteId === "string" && currentUser.siteId.trim()) {
      return [currentUser.siteId.trim()];
    }
    return [];
  }

  private async resolveAvatarForUser<T extends { avatarUrl?: string | null }>(
    user: T,
  ): Promise<T> {
    if (
      !user ||
      !user.avatarUrl ||
      typeof (this.r2Service as any)?.resolveAvatarDisplayUrl !== "function"
    ) {
      return user;
    }
    const signedUrl = await (this.r2Service as any).resolveAvatarDisplayUrl(
      user.avatarUrl,
    );
    if (!signedUrl || signedUrl === user.avatarUrl) return user;
    return { ...user, avatarUrl: signedUrl };
  }

  async findAll(
    query: UserQueryDto,
    currentUser?: {
      id?: string;
      roleId?: string | null;
      role?: { name: string } | string | null;
      siteId?: string | null;
      siteIds?: string[];
    },
  ) {
    const isAdmin = currentUser
      ? await this.isAdministrativeUser(currentUser)
      : false;

    let scopedQuery: UserQueryDto & { allowedSiteIds?: string[] } = query;
    let allowedSiteIds: string[] = [];

    if (currentUser && !isAdmin) {
      allowedSiteIds = this.resolveAllowedSiteIds(currentUser);
      if (query?.siteId && !allowedSiteIds.includes(query.siteId)) {
        throw new AppError(
          "Bạn không có quyền truy cập người dùng thuộc công trường này",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
      if (allowedSiteIds.length === 0) {
        const { page: safePage, limit: safeLimit } = calculatePaginationSkip(
          query?.page,
          query?.limit,
        );
        return {
          data: [],
          meta: formatPaginationMeta(safePage, safeLimit, 0),
        };
      }
      scopedQuery = {
        ...query,
        allowedSiteIds,
        excludeRoles: [ROLES.ADMIN],
      };
    }

    let result: { data: any[]; meta: any };
    if (
      scopedQuery.search?.trim() &&
      typeof this.repository.searchFts === "function"
    ) {
      result = await this.repository.searchFts(scopedQuery);
    } else {
      result = await this.repository.findAll(scopedQuery);
    }

    // SEC-23 & BOLA: Lọc bỏ metadata nhạy cảm, ẩn ADMIN & đảm bảo chỉ trả về user cùng công trường cho non-admin
    if (!isAdmin && Array.isArray(result.data)) {
      const scopedData = result.data.filter((u: any) => {
        if (currentUser && u?.role?.name === ROLES.ADMIN) {
          return false;
        }
        if (currentUser && allowedSiteIds.length > 0) {
          return (
            Array.isArray(u.siteIds) &&
            u.siteIds.some((s: string) => allowedSiteIds.includes(s))
          );
        }
        return true;
      });

      result = {
        ...result,
        data: scopedData.map((u: any) => {
          const {
            failedLoginAttempts,
            lockedUntil,
            mustChangePassword,
            ...safeUser
          } = u;
          return safeUser;
        }),
      };
    }

    if (Array.isArray(result?.data) && result.data.length > 0) {
      result = {
        ...result,
        data: await Promise.all(
          result.data.map((u: any) => this.resolveAvatarForUser(u)),
        ),
      };
    }

    return result;
  }

  async findById(
    id: string,
    currentUser?: {
      id?: string;
      roleId?: string | null;
      role?: { name: string } | string | null;
      siteId?: string | null;
      siteIds?: string[];
    },
  ) {
    const user = await this.repository.findById(id);

    if (!user) {
      throw new AppError("User not found", 404, ERROR_CODE.NOT_FOUND);
    }

    // SEC-23 & BOLA: Ẩn tài khoản ADMIN, lọc bỏ metadata nhạy cảm & kiểm tra phạm vi siteIds nếu người gọi không phải Admin
    if (currentUser) {
      const isAdmin = await this.isAdministrativeUser(currentUser);
      if (!isAdmin) {
        if (user.role?.name === ROLES.ADMIN && currentUser.id !== id) {
          throw new AppError("User not found", 404, ERROR_CODE.NOT_FOUND);
        }
        if (currentUser.id !== id) {
          const allowedSiteIds = this.resolveAllowedSiteIds(currentUser);
          const targetSiteIds = Array.isArray((user as any).siteIds)
            ? (user as any).siteIds
            : [];
          const hasSharedSite =
            allowedSiteIds.length > 0 &&
            targetSiteIds.some((s: string) => allowedSiteIds.includes(s));
          if (!hasSharedSite) {
            throw new AppError(
              "Bạn không có quyền xem thông tin người dùng ngoài công trường được phân công",
              403,
              ERROR_CODE.FORBIDDEN,
            );
          }
        }
        const {
          failedLoginAttempts,
          lockedUntil,
          mustChangePassword,
          ...safeUser
        } = user as any;
        return this.resolveAvatarForUser(safeUser);
      }
    }

    return this.resolveAvatarForUser(user);
  }

  async create(
    data: CreateUserDto,
    actorId?: string,
    currentUser?: ActorUserContext,
    metadata?: { ipAddress?: string; userAgent?: string },
  ) {
    const normalizedEmail = data.email.trim().toLowerCase();
    const existing = await this.repository.findByEmail(normalizedEmail);

    if (existing) {
      throw new AppError(
        "Email already in use",
        409,
        ERROR_CODE.DUPLICATE_ENTRY,
      );
    }

    let targetRole: { id: string; name: string } | null = null;
    if (typeof (this.repository as any).findRoleById === "function") {
      targetRole = await (this.repository as any).findRoleById(data.roleId);
      if (!targetRole) {
        throw new AppError("Vai trò không tồn tại", 404, ERROR_CODE.NOT_FOUND);
      }
    }

    const isTargetAdmin = await this.isAdministrativeUser({
      roleId: data.roleId,
      role: targetRole,
    });

    const actor =
      currentUser ?? (actorId ? await this.findById(actorId) : undefined);
    const isActorAdmin = actor ? await this.isAdministrativeUser(actor) : false;

    // Vertical hierarchy & subset validation: Non-admin actors cannot assign ADMIN or roles beyond their own permissions
    if (isTargetAdmin && !isActorAdmin) {
      throw new AppError(
        "Bạn không có quyền khởi tạo tài khoản Quản trị viên (Admin)",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    if (actor && !isActorAdmin) {
      const targetPermissions = await permissionCacheService
        .getRolePermissions(data.roleId)
        .catch(() => new Set<string>());

      if (
        targetPermissions.has(PERMISSIONS.USER_ROLE_ASSIGN) ||
        targetPermissions.has(PERMISSIONS.ROLE_PERMISSION_ASSIGN)
      ) {
        throw new AppError(
          "Chỉ Quản trị viên (Admin) mới có quyền khởi tạo tài khoản có đặc quyền phân vai trò hoặc phân quyền",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }

      if (targetPermissions.size > 0) {
        const actorPermissions = actor.roleId
          ? await permissionCacheService
              .getRolePermissions(actor.roleId)
              .catch(() => new Set<string>())
          : new Set<string>();
        const actorExtraPerms = Array.isArray((actor as any).permissions)
          ? ((actor as any).permissions as string[])
          : [];
        for (const p of actorExtraPerms) {
          actorPermissions.add(p);
        }

        const unauthorized = Array.from(targetPermissions).filter(
          (perm) => !actorPermissions.has(perm),
        );
        if (unauthorized.length > 0) {
          throw new AppError(
            "Bạn không thể tạo tài khoản với vai trò chứa quyền vượt quá quyền hiện có của bạn",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }
      }
    }

    let effectiveSiteIds: string[] = data.siteIds
      ? Array.from(new Set(data.siteIds))
      : [];

    if (currentUser) {
      if (!isActorAdmin) {
        const allowedSiteIds = this.resolveAllowedSiteIds(currentUser);
        if (allowedSiteIds.length === 0) {
          throw new AppError(
            "Bạn không có quyền tạo người dùng ngoài phạm vi công trường được phân công",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }
        if (data.siteIds !== undefined) {
          if (
            data.siteIds.length === 0 ||
            data.siteIds.some((sid) => !allowedSiteIds.includes(sid))
          ) {
            throw new AppError(
              "Bạn không có quyền gán người dùng vào công trường ngoài phạm vi được phân công",
              403,
              ERROR_CODE.FORBIDDEN,
            );
          }
          effectiveSiteIds = Array.from(new Set(data.siteIds));
        } else {
          effectiveSiteIds = [allowedSiteIds[0]];
        }
      }
    } else if (data.siteIds !== undefined && actorId) {
      if (!isActorAdmin) {
        const allowedSiteIds = this.resolveAllowedSiteIds(actor);
        if (
          data.siteIds.length === 0 ||
          allowedSiteIds.length === 0 ||
          data.siteIds.some((sid) => !allowedSiteIds.includes(sid))
        ) {
          throw new AppError(
            "Bạn không có quyền gán người dùng vào công trường ngoài phạm vi được phân công",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }
      }
    }

    if (effectiveSiteIds.length > 0) {
      await this.siteClient.assertSitesExist(effectiveSiteIds);
    }

    const passwordHash = await bcrypt.hash(data.password, 10);

    const createdUser = await this.repository.create({
      email: normalizedEmail,
      passwordHash,
      roleId: data.roleId,
      fullName: data.fullName,
      phoneNumber: data.phoneNumber,
      siteIds: effectiveSiteIds,
      isActive: true, // Admin-created users are active by default
      emailVerifiedAt: new Date(),
      mustChangePassword: data.mustChangePassword ?? true,
    });

    await this.safeAuditLog({
      actorId: actorId ?? currentUser?.id,
      action: AUDIT_ACTION.CREATE_USER,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: createdUser.id,
      details: {
        email: createdUser.email,
        roleId: data.roleId,
        siteIds: effectiveSiteIds,
      },
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });

    return createdUser;
  }

  async update(
    id: string,
    data: UpdateUserDto,
    actorId?: string,
    currentUser?: ActorUserContext,
    metadata?: { ipAddress?: string; userAgent?: string },
  ) {
    const existing = await this.findById(id, currentUser);

    if (data.isActive === false && actorId && actorId === id) {
      throw new AppError(
        "Không thể tự vô hiệu hóa tài khoản của chính mình",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const isTargetAdmin = await this.isAdministrativeUser(existing);

    // Vertical hierarchy check: Only administrative users can modify other administrative users
    if (isTargetAdmin && actorId && actorId !== id) {
      const actor = await this.findById(actorId);
      const isActorAdmin = await this.isAdministrativeUser(actor);
      if (!isActorAdmin) {
        throw new AppError(
          "Bạn không có quyền chỉnh sửa tài khoản Quản trị viên (Admin)",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    // Anti-lockout guard: Ngăn chặn vô hiệu hóa Quản trị viên (Admin) duy nhất
    if (data.isActive === false && existing.isActive) {
      if (existing.role?.name === ROLES.ADMIN) {
        const activeAdminsCount = await this.repository.countActiveAdmins(
          ROLES.ADMIN,
        );
        if (activeAdminsCount <= 1) {
          throw new AppError(
            "Không thể vô hiệu hóa Quản trị viên (Admin) duy nhất trong hệ thống",
            400,
            ERROR_CODE.VALIDATION_ERROR,
          );
        }
      }
    }

    // MED-01 Fix: Chặn mass assignment / trái phép thay đổi trạng thái tài khoản bởi non-admin
    if (
      data.isActive !== undefined &&
      data.isActive !== existing.isActive &&
      actorId
    ) {
      const actor = await this.findById(actorId);
      const isActorAdmin = await this.isAdministrativeUser(actor);
      if (!isActorAdmin) {
        throw new AppError(
          "Bạn không có quyền kích hoạt hoặc vô hiệu hóa tài khoản người dùng",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    // Chặn non-admin tự gán hoặc thay đổi phạm vi công trường (Tenancy Escalation Prevention)
    if (data.siteIds !== undefined && actorId) {
      const actor = await this.findById(actorId);
      const isActorAdmin = await this.isAdministrativeUser(actor);
      if (!isActorAdmin) {
        throw new AppError(
          "Chỉ Quản trị viên (Admin) mới có quyền phân công công trường cho người dùng",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    const updatePayload: {
      isActive?: boolean;
      emailVerifiedAt?: Date | null;
      fullName?: string;
      phoneNumber?: string | null;
      siteIds?: string[];
    } = {};

    if (data.isActive !== undefined) {
      updatePayload.isActive = data.isActive;
      if (data.isActive === true && existing.emailVerifiedAt === null) {
        updatePayload.emailVerifiedAt = new Date();
      }
    }
    if (data.fullName !== undefined) updatePayload.fullName = data.fullName;
    if (data.phoneNumber !== undefined) {
      updatePayload.phoneNumber =
        data.phoneNumber === "" ? null : data.phoneNumber;
    }
    if (data.siteIds !== undefined) {
      updatePayload.siteIds = Array.from(new Set(data.siteIds));
      if (updatePayload.siteIds.length > 0) {
        await this.siteClient.assertSitesExist(updatePayload.siteIds);
      }
    }

    const isDeactivating =
      data.isActive === false && Boolean(existing.isActive);
    const prevSiteIds = Array.isArray(existing.siteIds) ? existing.siteIds : [];
    const removedAnySite =
      updatePayload.siteIds !== undefined &&
      prevSiteIds.some(
        (sid: string) => !updatePayload.siteIds!.includes(sid),
      );

    const updatedUser = await (this.repository as any).update(
      id,
      updatePayload,
      {
        revokeSessions: isDeactivating,
        preventLastAdminDeactivation:
          isDeactivating && existing.role?.name === ROLES.ADMIN,
      },
    );

    permissionCacheService.invalidateUser(id);

    if (isDeactivating || removedAnySite) {
      await tokenRevocationService.revokeUserAccess(id, {
        revokeSessions: false,
      });
    }

    await this.safeAuditLog({
      actorId: actorId ?? currentUser?.id,
      action: AUDIT_ACTION.UPDATE_USER,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: id,
      details: { updatedFields: Object.keys(updatePayload) },
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });

    integrationService
      .dispatchDomainWebhookEvent(
        WEBHOOK_EVENTS.USER_UPDATED,
        {
          event: WEBHOOK_EVENTS.USER_UPDATED,
          userId: id,
          actorId: actorId || null,
          updatedFields: Object.keys(updatePayload),
          source: "ADMIN_USER_UPDATE",
          updatedAt: new Date().toISOString(),
        },
        {
          scope: "users_or_admins",
          userIds: actorId ? [id, actorId] : [id],
        },
      )
      .catch((err: any) =>
        console.warn(
          "[UserService] Failed to dispatch user.updated webhook:",
          err?.message || err,
        ),
      );

    return updatedUser;
  }

  async assignSites(
    id: string,
    siteIds: string[],
    actorId?: string,
    metadata?: { ipAddress?: string; userAgent?: string },
  ) {
    const existing = await this.findById(id);

    // Chặn non-admin phân công hoặc thay đổi phạm vi công trường
    if (actorId) {
      const actor = await this.findById(actorId);
      const isActorAdmin = await this.isAdministrativeUser(actor);
      if (!isActorAdmin) {
        throw new AppError(
          "Chỉ Quản trị viên (Admin) mới có quyền phân công công trường cho người dùng",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    const uniqueSiteIds = Array.from(new Set(siteIds));
    if (uniqueSiteIds.length > 0) {
      await this.siteClient.assertSitesExist(uniqueSiteIds);
    }

    const prevSiteIds = Array.isArray(existing.siteIds) ? existing.siteIds : [];
    const removedAnySite = prevSiteIds.some(
      (sid: string) => !uniqueSiteIds.includes(sid),
    );

    const updated = await this.repository.assignSites(id, uniqueSiteIds);
    permissionCacheService.invalidateUser(id);

    if (removedAnySite) {
      await tokenRevocationService.revokeUserAccess(id, {
        revokeSessions: false,
      });
    }

    await this.safeAuditLog({
      actorId,
      action: AUDIT_ACTION.ASSIGN_USER_SITES,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: id,
      details: { previousSiteIds: prevSiteIds, siteIds: uniqueSiteIds },
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });

    return updated;
  }

  async softDelete(
    id: string,
    adminId: string,
    metadata?: { ipAddress?: string; userAgent?: string },
    currentUser?: ActorUserContext,
  ) {
    if (id === adminId) {
      throw new AppError(
        "Cannot delete your own account",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }
    const userToDelete = await this.findById(id, currentUser);

    // Vertical hierarchy check: Only administrative users can delete other administrative users
    const isTargetAdmin = await this.isAdministrativeUser(userToDelete);
    if (isTargetAdmin) {
      const actor = await this.findById(adminId);
      const isActorAdmin = await this.isAdministrativeUser(actor);
      if (!isActorAdmin) {
        throw new AppError(
          "Bạn không có quyền xóa tài khoản Quản trị viên (Admin)",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    // Anti-lockout guard: Ngăn chặn xóa tài khoản Quản trị viên (Admin) duy nhất
    if (userToDelete.isActive && userToDelete.role?.name === ROLES.ADMIN) {
      const activeAdminsCount = await this.repository.countActiveAdmins(
        ROLES.ADMIN,
      );
      if (activeAdminsCount <= 1) {
        throw new AppError(
          "Không thể xóa tài khoản Quản trị viên (Admin) duy nhất trong hệ thống",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
    }

    // SEC-20: Tombstone pattern khi xóa mềm để giải phóng unique constraints (email, phone)
    // chống tấn công Denial of Service khi người dùng tái đăng ký, đồng thời dọn dẹp file avatar trên R2.
    const now = Date.now();
    const tombstoneEmail = userToDelete.email
      ? `deleted_${now}_${id}@tombstone.local`
      : undefined;

    let outboxCreatedInTx = false;
    const result = await this.repository.softDelete(
      id,
      adminId,
      {
        email: tombstoneEmail,
        phoneNumber: null,
        archivedEmail: userToDelete.email ?? null,
        archivedPhoneNumber: userToDelete.phoneNumber ?? null,
      },
      async (tx, deletedRow) => {
        if (typeof this.eventBus?.publish === "function") {
          await this.eventBus.publish(
            EVENT_NAMES.USER_SOFT_DELETED,
            {
              userId: id,
              deletedBy: adminId || null,
              deletedAt: deletedRow?.deletedAt || new Date(),
            },
            { tx, aggregateId: id },
          );
          outboxCreatedInTx = true;
        }
      },
    );
    permissionCacheService.invalidateUser(id);
    await tokenRevocationService.revokeUserAccess(id, {
      revokeSessions: false,
    });

    // Dọn dẹp avatar R2 của người dùng bị xóa mềm (chặn path traversal & URL ngoài bucket)
    if (userToDelete.avatarUrl) {
      try {
        const key = this.resolveSafeOwnedAvatarKey(userToDelete.avatarUrl, id);
        if (key) {
          this.r2Service.deleteFile(key).catch(() => {});
        }
      } catch {
        // Bỏ qua lỗi dọn dẹp storage ngoài luồng chính
      }
    }

    await this.safeAuditLog({
      actorId: adminId,
      action: AUDIT_ACTION.DELETE_USER,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: id,
      details: { deletedBy: adminId },
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });

    const [deletedUser] = result;
    const deletedAt = deletedUser?.deletedAt || new Date();

    if (!outboxCreatedInTx && typeof this.eventBus?.publish === "function") {
      await this.eventBus
        .publish(EVENT_NAMES.USER_SOFT_DELETED, {
          userId: id,
          deletedBy: adminId || null,
          deletedAt,
        })
        .catch((err) => {
          console.warn(
            "[UserService] Failed to publish user.soft_deleted event:",
            err?.message || err,
          );
        });
    } else if (
      process.env.NODE_ENV !== "test" &&
      typeof this.eventBus?.relayPendingOutboxEvents === "function"
    ) {
      setImmediate(() => {
        this.eventBus.relayPendingOutboxEvents(10).catch(() => {});
      });
    }

    return result;
  }

  async restore(
    id: string,
    adminId: string,
    metadata?: { ipAddress?: string; userAgent?: string },
    currentUser?: ActorUserContext,
  ) {
    const userToRestore = (await this.repository.findWithDeleted(id)) as any;

    if (userToRestore) {
      await this.assertSharedSiteAccess(userToRestore, currentUser);
    }

    if (!userToRestore || !userToRestore.deletedAt) {
      throw new AppError(
        "Người dùng không ở trạng thái bị xóa",
        400,
        ERROR_CODE.BAD_REQUEST,
      );
    }

    // Vertical hierarchy check: Only administrative users can restore other administrative users
    const isTargetAdmin = await this.isAdministrativeUser(userToRestore);
    if (isTargetAdmin) {
      const actor = await this.findById(adminId);
      const isActorAdmin = await this.isAdministrativeUser(actor);
      if (!isActorAdmin) {
        throw new AppError(
          "Bạn không có quyền khôi phục tài khoản Quản trị viên (Admin)",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    const restoreOptions: {
      emailVerifiedAt?: Date;
      email?: string | null;
      phoneNumber?: string | null;
      clearArchived?: boolean;
    } = {};
    if (userToRestore.emailVerifiedAt === null) {
      restoreOptions.emailVerifiedAt = new Date();
    }
    if (
      userToRestore.archivedEmail !== undefined ||
      userToRestore.archivedPhoneNumber !== undefined
    ) {
      if (userToRestore.archivedEmail) {
        restoreOptions.email = userToRestore.archivedEmail;
      }
      if (userToRestore.archivedPhoneNumber) {
        restoreOptions.phoneNumber = userToRestore.archivedPhoneNumber;
      }
      restoreOptions.clearArchived = true;
    }

    const restored = await this.repository.restore(
      id,
      Object.keys(restoreOptions).length > 0 ? restoreOptions : undefined,
    );
    permissionCacheService.invalidateUser(id);

    await this.safeAuditLog({
      actorId: adminId,
      action: AUDIT_ACTION.RESTORE_USER,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: id,
      details: { restoredBy: adminId },
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });

    return restored;
  }

  async adminResetPassword(
    id: string,
    data: AdminResetPasswordDto,
    adminId: string,
    metadata?: { ipAddress?: string; userAgent?: string },
    currentUser?: ActorUserContext,
  ): Promise<AdminResetPasswordResponseDto> {
    const targetUser = await this.findById(id, currentUser);

    // Vertical hierarchy check: Only administrative users can reset password for other administrative users
    const isTargetAdmin = await this.isAdministrativeUser(targetUser);
    if (isTargetAdmin && adminId !== id) {
      const actor = await this.findById(adminId);
      const isActorAdmin = await this.isAdministrativeUser(actor);
      if (!isActorAdmin) {
        throw new AppError(
          "Bạn không có quyền đặt lại mật khẩu cho Quản trị viên (Admin)",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    const passwordToSet =
      data.newPassword || this.generateStrongTemporaryPassword(16);

    const passwordHash = await bcrypt.hash(passwordToSet, 10);
    const mustChangePassword = data.mustChangePassword ?? true;

    const result = await this.repository.adminResetPassword(
      id,
      passwordHash,
      mustChangePassword,
    );

    permissionCacheService.invalidateUser(id);
    await tokenRevocationService.revokeUserAccess(id, {
      revokeSessions: false,
    });

    await this.safeAuditLog({
      actorId: adminId,
      action: AUDIT_ACTION.ADMIN_RESET_PASSWORD,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: id,
      details: { mustChangePassword, resetBy: adminId },
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });

    return {
      ...result,
      temporaryPassword: data.newPassword ? undefined : passwordToSet,
    };
  }

  // ────── Session Management ──────

  async getUserSessions(userId: string, currentUser?: ActorUserContext) {
    if (currentUser) {
      const isActorAdmin = await this.isAdministrativeUser(currentUser);
      if (!isActorAdmin) {
        throw new AppError(
          "Chỉ Quản trị viên (Admin) mới có quyền xem phiên đăng nhập của người dùng",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }
    await this.findById(userId, currentUser);
    const sessions = await this.repository.findSessionsByUserId(userId);
    return sessions.map((s) => ({
      id: s.id,
      deviceName: parseUserAgent(s.userAgent || undefined),
      ipAddress: s.ipAddress || "Không rõ",
      createdAt: s.createdAt,
      expiresAt: s.expiresAt,
    }));
  }

  async revokeUserSession(
    userId: string,
    sessionId: string,
    adminId?: string,
    metadata?: { ipAddress?: string; userAgent?: string },
    currentUser?: ActorUserContext,
  ) {
    const user = await this.findById(userId, currentUser);
    const isTargetAdmin = await this.isAdministrativeUser(user);
    if (isTargetAdmin && adminId && adminId !== userId) {
      const actor = await this.findById(adminId);
      const isActorAdmin = await this.isAdministrativeUser(actor);
      if (!isActorAdmin) {
        throw new AppError(
          "Bạn không có quyền thu hồi phiên đăng nhập của Quản trị viên (Admin)",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    const session = await this.repository.findSessionById(userId, sessionId);
    if (!session) {
      throw new AppError(
        "Phiên đăng nhập không tồn tại hoặc đã hết hạn",
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }
    await this.repository.deleteSessionById(userId, sessionId);
    await this.repository.createAuditLog({
      actorId: adminId,
      action: AUDIT_ACTION.REVOKE_USER_SESSION,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: userId,
      details: { sessionId },
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });
  }

  async revokeAllUserSessions(
    userId: string,
    adminId?: string,
    metadata?: { ipAddress?: string; userAgent?: string },
    currentUser?: ActorUserContext,
  ) {
    const user = await this.findById(userId, currentUser);
    const isTargetAdmin = await this.isAdministrativeUser(user);
    if (isTargetAdmin && adminId && adminId !== userId) {
      const actor = await this.findById(adminId);
      const isActorAdmin = await this.isAdministrativeUser(actor);
      if (!isActorAdmin) {
        throw new AppError(
          "Bạn không có quyền thu hồi phiên đăng nhập của Quản trị viên (Admin)",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    const deleted = await this.repository.deleteAllSessionsByUserId(userId);
    await this.repository.createAuditLog({
      actorId: adminId,
      action: AUDIT_ACTION.REVOKE_ALL_USER_SESSIONS,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: userId,
      details: { revokedCount: deleted.count },
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });
    return { count: deleted.count };
  }

  // ────── Device Management ──────

  async getUserDevices(userId: string, currentUser?: ActorUserContext) {
    if (currentUser) {
      const isActorAdmin = await this.isAdministrativeUser(currentUser);
      if (!isActorAdmin) {
        throw new AppError(
          "Chỉ Quản trị viên (Admin) mới có quyền xem thiết bị đăng nhập của người dùng",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }
    await this.findById(userId, currentUser);
    const devices = await this.repository.findDevicesByUserId(userId);
    return devices.map((d) => ({
      id: d.id,
      deviceName: d.deviceName || "Thiết bị không rõ",
      ipAddress: d.ipAddress || "Không rõ",
      lastLoginAt: d.lastLoginAt,
      createdAt: d.createdAt,
    }));
  }

  async unassignSiteFromAllUsers(siteId: string): Promise<{ updatedCount: number }> {
    const affectedUserIds =
      await this.repository.unassignSiteFromAllUsers(siteId);
    for (const uid of affectedUserIds) {
      permissionCacheService.invalidateUser(uid);
      await tokenRevocationService.revokeUserAccess(uid, {
        revokeSessions: false,
      });
    }
    return { updatedCount: affectedUserIds.length };
  }

  async deleteUserDevice(
    userId: string,
    deviceId: string,
    adminId?: string,
    metadata?: { ipAddress?: string; userAgent?: string },
    currentUser?: ActorUserContext,
  ) {
    const user = await this.findById(userId, currentUser);
    const isTargetAdmin = await this.isAdministrativeUser(user);
    if (isTargetAdmin && adminId && adminId !== userId) {
      const actor = await this.findById(adminId);
      const isActorAdmin = await this.isAdministrativeUser(actor);
      if (!isActorAdmin) {
        throw new AppError(
          "Bạn không có quyền xóa thiết bị của Quản trị viên (Admin)",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    const device = await this.repository.findDeviceById(userId, deviceId);
    if (!device) {
      throw new AppError(
        "Thiết bị không tồn tại",
        404,
        ERROR_CODE.DEVICE_NOT_FOUND,
      );
    }
    await this.repository.deleteDeviceById(userId, deviceId);
    await this.repository.createAuditLog({
      actorId: adminId,
      action: AUDIT_ACTION.DELETE_USER_DEVICE,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: userId,
      details: { deviceId, deviceName: device.deviceName },
      ipAddress: metadata?.ipAddress,
      userAgent: metadata?.userAgent,
    });
  }

  /**
   * Lấy danh sách người nhận cảnh báo vi phạm PPE (M2M internal lookup cho Notification Service).
   */
  async findIncidentNotificationRecipients(siteId?: string) {
    return this.repository.findIncidentNotificationRecipients(siteId);
  }

  /**
   * Lấy danh sách UUID toàn bộ người dùng đang hoạt động theo lô cursor (M2M cho Notification broadcast).
   */
  async findActiveRecipientIds(params?: { cursor?: string; limit?: number }) {
    return this.repository.findActiveRecipientIdsBatch(params);
  }

  /**
   * Lấy danh sách nhân sự vận hành an toàn của công trường phục vụ điều phối sự cố.
   * Áp dụng kiểm tra phạm vi công trường (Anti-BOLA) và kiểm tra quyền tối thiểu (Defense-in-Depth).
   */
  async findSiteStaff(
    siteId: string,
    caller?: {
      id?: string;
      role?: string | { name: string } | null;
      siteId?: string | null;
      siteIds?: string[];
      permissions?: string[];
    },
  ): Promise<SiteStaffItemDto[]> {
    if (!caller) {
      throw new AppError(
        "Bạn không có quyền truy cập danh sách nhân sự công trường",
        403,
        ERROR_CODE.FORBIDDEN,
      );
    }

    const callerRoleName =
      typeof caller.role === "string" ? caller.role : caller.role?.name;
    const isAdmin = callerRoleName === ROLES.ADMIN;

    if (!isAdmin) {
      if (Array.isArray(caller.permissions)) {
        const hasAllowedPermission = caller.permissions.some((perm) =>
          SITE_STAFF_ALLOWED_PERMISSIONS.includes(perm),
        );
        if (!hasAllowedPermission) {
          throw new AppError(
            "Bạn không có quyền xem thông tin nhân sự điều phối sự cố",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }
      }

      const allowedSiteIds = new Set<string>();
      if (Array.isArray(caller.siteIds)) {
        for (const sid of caller.siteIds) {
          if (sid) allowedSiteIds.add(sid);
        }
      }
      if (caller.siteId) {
        allowedSiteIds.add(caller.siteId);
      }

      if (!allowedSiteIds.has(siteId)) {
        throw new AppError(
          "Bạn không có quyền xem nhân sự của công trường này",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    const staff = await this.repository.findSiteStaff(siteId);

    const canViewStaffPii =
      isAdmin ||
      (Array.isArray(caller.permissions) &&
        caller.permissions.some((perm) =>
          SITE_STAFF_PII_PERMISSIONS.includes(perm),
        ));
    if (canViewStaffPii) {
      return staff;
    }

    return staff.map((item) => ({
      ...item,
      email: null as unknown as string,
      phoneNumber: null,
    }));
  }
}
