import { RbacRepository } from "./rbac.repository";
import { userRepository } from "../users/user.repository";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import {
  CreateRoleDto,
  UpdateRoleDto,
  RoleQueryDto,
  AuditLogQueryDto,
} from "./rbac.dto";
import { permissionCacheService } from "../../common/services/permission-cache.service";
import { tokenRevocationService } from "../../common/services/token-revocation.service";
import { ROLES } from "../../common/constants/role.constant";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import {
  AUDIT_ACTION,
  AUDIT_TARGET_TYPE,
} from "../../common/constants/audit-log.constant";
import {
  NOTIFICATION_TYPE,
  NOTIFICATION_PRIORITY,
} from "../../common/constants/notification.constant";
import { notificationDispatcher } from "../../common/services/notification-dispatcher.service";

export class RbacService {
  private readonly repository: RbacRepository;

  constructor(repository?: RbacRepository) {
    this.repository = repository || new RbacRepository();
  }

  private async getRolePermissionAssignId(): Promise<string | null> {
    const perm = await this.repository.findPermissionByName(
      PERMISSIONS.ROLE_PERMISSION_ASSIGN,
    );
    return perm?.id ?? null;
  }

  private async findUserForRoleCheck(userId: string) {
    if (typeof (this.repository as any)?.findUserById === "function") {
      return (this.repository as any).findUserById(userId);
    }
    return userRepository.findUserWithRole(userId);
  }

  private async assignRoleForUser(userId: string, roleId: string) {
    if (typeof (this.repository as any)?.assignUserRole === "function") {
      return (this.repository as any).assignUserRole(userId, roleId);
    }
    return userRepository.assignRole(userId, roleId);
  }

  async findAllRoles(query: RoleQueryDto) {
    return this.repository.findAllRoles(query);
  }

  async findRoleById(id: string) {
    const role = await this.repository.findRoleById(id);
    if (!role) {
      throw new AppError("Role not found", 404, ERROR_CODE.NOT_FOUND);
    }
    return role;
  }

  async createRole(
    data: CreateRoleDto,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    const existing = await this.repository.findRoleByName(data.name);
    if (existing) {
      throw new AppError(
        `Role with name '${data.name}' already exists`,
        409,
        ERROR_CODE.DUPLICATE_ENTRY,
      );
    }

    const uniquePermissionIds = data.permissionIds
      ? Array.from(new Set(data.permissionIds))
      : undefined;

    if (uniquePermissionIds && uniquePermissionIds.length > 0) {
      const validPermissions = await this.repository.findPermissionsByIds(
        uniquePermissionIds,
      );
      if (validPermissions.length !== uniquePermissionIds.length) {
        throw new AppError(
          "One or more permission IDs are invalid",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }

      if (context?.actorId) {
        const actor = await this.findUserForRoleCheck(context.actorId);
        const isActorAdmin = actor?.role?.name === ROLES.ADMIN;

        if (!isActorAdmin) {
          const actorPermissions = actor?.roleId
            ? await permissionCacheService.getRolePermissions(actor.roleId)
            : new Set<string>();

          const unauthorizedPerms = validPermissions.filter(
            (p) => !actorPermissions.has(p.name),
          );

          if (unauthorizedPerms.length > 0) {
            throw new AppError(
              "Bạn không thể gán các quyền vượt quá tập quyền hiện có của vai trò bạn đang sở hữu (Subset Validation)",
              403,
              ERROR_CODE.FORBIDDEN,
            );
          }

          const hasDelegationPerm = validPermissions.some(
            (p) =>
              p.name === PERMISSIONS.ROLE_PERMISSION_ASSIGN ||
              p.name === PERMISSIONS.USER_ROLE_ASSIGN,
          );
          if (hasDelegationPerm) {
            throw new AppError(
              "Chỉ Quản trị viên (Admin) mới có quyền cấp các đặc quyền quản trị vai trò và phân quyền",
              403,
              ERROR_CODE.FORBIDDEN,
            );
          }
        }
      }
    }

    const role = await this.repository.createRole({
      ...data,
      permissionIds: uniquePermissionIds,
    });

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.CREATE_ROLE,
      targetType: AUDIT_TARGET_TYPE.ROLE,
      targetId: role.id,
      details: {
        name: role.name,
        description: role.description,
        permissionsCount: uniquePermissionIds?.length || 0,
      },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    return this.findRoleById(role.id);
  }

  async updateRole(
    id: string,
    data: UpdateRoleDto,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    const role = await this.findRoleById(id);

    if (context?.actorId) {
      const actor = await this.findUserForRoleCheck(context.actorId);
      const isActorAdmin = actor?.role?.name === ROLES.ADMIN;
      if (!isActorAdmin) {
        if (role.isSystem || role.name === ROLES.ADMIN) {
          throw new AppError(
            "Chỉ Quản trị viên (Admin) mới có quyền chỉnh sửa vai trò hệ thống",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }
        const actorPermissions = actor?.roleId
          ? await permissionCacheService.getRolePermissions(actor.roleId)
          : new Set<string>();
        const rolePermissions = Array.isArray(role.permissions)
          ? role.permissions
          : [];
        const hasHigherPerm = rolePermissions.some(
          (p: { name?: string }) => p.name && !actorPermissions.has(p.name),
        );
        if (hasHigherPerm) {
          throw new AppError(
            "Bạn không thể chỉnh sửa vai trò chứa quyền vượt quá tập quyền hiện có của bạn",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }
      }
    }

    if (data.name && data.name !== role.name) {
      if (role.isSystem) {
        throw new AppError(
          `Cannot rename system role '${role.name}'`,
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }

      const existing = await this.repository.findRoleByName(data.name);
      if (existing && existing.id !== id) {
        throw new AppError(
          `Role with name '${data.name}' already exists`,
          409,
          ERROR_CODE.DUPLICATE_ENTRY,
        );
      }
    }

    const updated = await this.repository.updateRole(id, data);
    permissionCacheService.invalidateRole(id);

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.UPDATE_ROLE,
      targetType: AUDIT_TARGET_TYPE.ROLE,
      targetId: id,
      details: {
        previous: { name: role.name, description: role.description },
        updated: data,
      },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    return this.findRoleById(updated.id);
  }

  async deleteRole(
    id: string,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    const role = await this.findRoleById(id);

    if (role.isSystem) {
      throw new AppError(
        `Cannot delete system role '${role.name}'`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (context?.actorId) {
      const actor = await this.findUserForRoleCheck(context.actorId);
      const isActorAdmin = actor?.role?.name === ROLES.ADMIN;
      if (!isActorAdmin) {
        const actorPermissions = actor?.roleId
          ? await permissionCacheService.getRolePermissions(actor.roleId)
          : new Set<string>();
        const rolePermissions = Array.isArray(role.permissions)
          ? role.permissions
          : [];
        const hasHigherPerm = rolePermissions.some(
          (p: { name?: string }) => p.name && !actorPermissions.has(p.name),
        );
        if (hasHigherPerm) {
          throw new AppError(
            "Bạn không thể xóa vai trò chứa quyền vượt quá tập quyền hiện có của bạn",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }
      }
    }

    if (role.userCount > 0) {
      throw new AppError(
        `Cannot delete role '${role.name}' because it currently has ${role.userCount} assigned users. Reassign users first.`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    await this.repository.deleteRole(id);
    permissionCacheService.invalidateRole(id);

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.DELETE_ROLE,
      targetType: AUDIT_TARGET_TYPE.ROLE,
      targetId: id,
      details: { name: role.name },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });
  }

  async findAllPermissions(query?: {
    page?: number;
    limit?: number;
    resource?: string;
  }) {
    return this.repository.findAllPermissions(query);
  }

  async syncRolePermissions(
    roleId: string,
    permissionIds: string[],
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    const role = await this.findRoleById(roleId);
    const uniquePermissionIds = Array.from(new Set(permissionIds));

    const validPermissions =
      uniquePermissionIds.length > 0
        ? await this.repository.findPermissionsByIds(uniquePermissionIds)
        : [];
    if (validPermissions.length !== uniquePermissionIds.length) {
      throw new AppError(
        "One or more permission IDs are invalid",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (context?.actorId) {
      const actor = await this.findUserForRoleCheck(context.actorId);
      const isActorAdmin = actor?.role?.name === ROLES.ADMIN;

      // 1. Anti-privilege escalation: Only ADMIN can modify permissions of system roles or ADMIN role
      if ((role.name === ROLES.ADMIN || role.isSystem) && !isActorAdmin) {
        throw new AppError(
          role.name === ROLES.ADMIN
            ? "Chỉ Quản trị viên (Admin) mới có quyền chỉnh sửa quyền của vai trò Quản trị viên"
            : "Chỉ Quản trị viên (Admin) mới có quyền chỉnh sửa quyền của vai trò hệ thống",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }

      // 2. Anti-self-escalation: Non-admin actors cannot alter their own role's permissions
      if (!isActorAdmin && actor?.roleId === roleId) {
        throw new AppError(
          "Không được phép tự gán hoặc thay đổi quyền cho vai trò của chính mình",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }

      // 3. Subset validation: Non-admin actors can only assign permissions they already possess
      if (!isActorAdmin) {
        const actorPermissions = actor?.roleId
          ? await permissionCacheService.getRolePermissions(actor.roleId)
          : new Set<string>();

        const unauthorizedPerms = validPermissions.filter(
          (p) => !actorPermissions.has(p.name),
        );

        if (unauthorizedPerms.length > 0) {
          throw new AppError(
            "Bạn không thể gán các quyền vượt quá tập quyền hiện có của vai trò bạn đang sở hữu (Subset Validation)",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }

        const hasDelegationPerm = validPermissions.some(
          (p) =>
            p.name === PERMISSIONS.ROLE_PERMISSION_ASSIGN ||
            p.name === PERMISSIONS.USER_ROLE_ASSIGN,
        );
        if (hasDelegationPerm) {
          throw new AppError(
            "Chỉ Quản trị viên (Admin) mới có quyền cấp các đặc quyền quản trị vai trò và phân quyền",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }
      }
    }

    // Anti-lockout protection: ADMIN role must retain ROLE_PERMISSION_ASSIGN
    if (role.name === ROLES.ADMIN) {
      const assignPermId = await this.getRolePermissionAssignId();
      if (
        uniquePermissionIds.length === 0 ||
        (assignPermId && !uniquePermissionIds.includes(assignPermId))
      ) {
        throw new AppError(
          "Security Violation: Cannot revoke ROLE_PERMISSION_ASSIGN permission from the ADMIN role.",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
    }

    await this.repository.syncRolePermissions(roleId, uniquePermissionIds);
    permissionCacheService.invalidateRole(roleId);
    await tokenRevocationService.revokeRoleAccess(roleId);

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.SYNC_ROLE_PERMISSIONS,
      targetType: AUDIT_TARGET_TYPE.ROLE,
      targetId: roleId,
      details: {
        roleName: role.name,
        previousCount: role.permissions.length,
        newCount: uniquePermissionIds.length,
      },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    return this.findRoleById(roleId);
  }

  async removePermissionFromRole(
    roleId: string,
    permissionId: string,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    const role = await this.findRoleById(roleId);

    if (context?.actorId) {
      const actor = await this.findUserForRoleCheck(context.actorId);
      const isActorAdmin = actor?.role?.name === ROLES.ADMIN;

      // Anti-privilege escalation: System roles & ADMIN role can only be modified by an ADMIN
      if ((role.name === ROLES.ADMIN || role.isSystem) && !isActorAdmin) {
        throw new AppError(
          role.name === ROLES.ADMIN
            ? "Chỉ Quản trị viên (Admin) mới có quyền chỉnh sửa quyền của vai trò Quản trị viên"
            : "Chỉ Quản trị viên (Admin) mới có quyền chỉnh sửa quyền của vai trò hệ thống",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }

      // Anti-self-escalation: Non-admin actors cannot alter their own role's permissions
      if (!isActorAdmin && actor?.roleId === roleId) {
        throw new AppError(
          "Không được phép tự thay đổi quyền cho vai trò của chính mình",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    // Anti-lockout protection: ADMIN role must retain ROLE_PERMISSION_ASSIGN
    if (role.name === ROLES.ADMIN) {
      const assignPermId = await this.getRolePermissionAssignId();
      if (assignPermId && assignPermId === permissionId) {
        throw new AppError(
          "Security Violation: Cannot revoke ROLE_PERMISSION_ASSIGN permission from the ADMIN role.",
          400,
          ERROR_CODE.VALIDATION_ERROR,
        );
      }
    }

    await this.repository.removePermissionFromRole(roleId, permissionId);
    permissionCacheService.invalidateRole(roleId);
    await tokenRevocationService.revokeRoleAccess(roleId);

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.REMOVE_ROLE_PERMISSION,
      targetType: AUDIT_TARGET_TYPE.ROLE,
      targetId: roleId,
      details: { roleName: role.name, permissionId },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    return this.findRoleById(roleId);
  }

  async assignUserRole(
    userId: string,
    newRoleId: string,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    if (context?.actorId && context.actorId === userId) {
      throw new AppError(
        "Bạn không thể tự thay đổi vai trò của chính mình",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const targetRole = await this.findRoleById(newRoleId);
    const currentUser = await this.findUserForRoleCheck(userId);
    if (!currentUser) {
      throw new AppError("User not found", 404, ERROR_CODE.NOT_FOUND);
    }

    const targetPermissions = await permissionCacheService.getRolePermissions(
      targetRole.id,
    );
    const isTargetAdmin =
      targetRole.name === ROLES.ADMIN ||
      targetPermissions.has(PERMISSIONS.USER_ROLE_ASSIGN) ||
      targetPermissions.has(PERMISSIONS.ROLE_PERMISSION_ASSIGN);
    const isCurrentAdminRole = currentUser.role?.name === ROLES.ADMIN;

    const actor = context?.actorId
      ? await this.findUserForRoleCheck(context.actorId)
      : null;
    const isActorAdmin = actor?.role?.name === ROLES.ADMIN;

    // SEC-05 Fix: Privilege escalation & vertical hierarchy guard
    if (isTargetAdmin || isCurrentAdminRole) {
      if (!isActorAdmin) {
        throw new AppError(
          isCurrentAdminRole && !isTargetAdmin
            ? "Chỉ Quản trị viên (Admin) mới có quyền thay đổi hoặc hạ vai trò của Quản trị viên"
            : "Chỉ Quản trị viên (Admin) mới có quyền cấp vai trò Quản trị viên cho người dùng",
          403,
          ERROR_CODE.FORBIDDEN,
        );
      }
    }

    // P0-02 Fix: Non-admin actors must satisfy shared-site access & permission subset validation
    if (actor && !isActorAdmin) {
      if (Array.isArray(actor.siteIds)) {
        const targetSites: string[] = Array.isArray(currentUser.siteIds)
          ? currentUser.siteIds
          : [];
        const hasSharedSite =
          actor.siteIds.length > 0 &&
          targetSites.some((sid: string) => actor.siteIds.includes(sid));
        if (!hasSharedSite) {
          throw new AppError(
            "Bạn không có quyền gán vai trò cho người dùng ngoài công trường được phân công",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }
      }

      if (targetPermissions.size > 0) {
        const actorPermissions = actor.roleId
          ? await permissionCacheService
              .getRolePermissions(actor.roleId)
              .catch(() => new Set<string>())
          : new Set<string>();
        const unauthorizedPerms = Array.from(targetPermissions).filter(
          (perm) => !actorPermissions.has(perm),
        );
        if (unauthorizedPerms.length > 0) {
          throw new AppError(
            "Bạn không thể gán vai trò chứa quyền vượt quá tập quyền hiện có của bạn (Subset Validation)",
            403,
            ERROR_CODE.FORBIDDEN,
          );
        }
      }
    }

    // SEC-06 Fix: Anti-lockout guard: Ngăn chặn hạ quyền Quản trị viên (Admin) duy nhất
    if (
      currentUser.isActive &&
      !currentUser.deletedAt &&
      currentUser.roleId !== targetRole.id
    ) {
      const isTargetAdminRole = targetRole.name === ROLES.ADMIN;

      if (isCurrentAdminRole && !isTargetAdminRole) {
        const activeAdminsCount = await userRepository.countActiveAdmins(
          ROLES.ADMIN,
        );
        if (activeAdminsCount <= 1) {
          throw new AppError(
            "Không thể hạ quyền Quản trị viên (Admin) duy nhất trong hệ thống",
            400,
            ERROR_CODE.VALIDATION_ERROR,
          );
        }
      }
    }

    const oldRoleId = currentUser.roleId;

    const user = await this.assignRoleForUser(userId, targetRole.id);
    if (oldRoleId && oldRoleId !== targetRole.id) {
      permissionCacheService.invalidateRole(oldRoleId);
    }
    permissionCacheService.invalidateRole(user.roleId);
    permissionCacheService.invalidateUser(userId);
    if (oldRoleId !== targetRole.id) {
      await tokenRevocationService.revokeUserAccess(userId, {
        revokeSessions: false,
      });
    }

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.ASSIGN_USER_ROLE,
      targetType: AUDIT_TARGET_TYPE.USER,
      targetId: userId,
      details: { userEmail: user.email, assignedRole: targetRole.name },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    // Thông báo cho user biết vai trò của họ vừa được cập nhật
    notificationDispatcher
      .notify(
        userId,
        NOTIFICATION_TYPE.INFO,
        "Cập nhật vai trò tài khoản",
        `Vai trò tài khoản của bạn đã được cập nhật thành: ${targetRole.name}.`,
        { priority: NOTIFICATION_PRIORITY.HIGH },
      )
      .catch((err: any) => console.error("Failed to notify role assignment:", err));

    return user;
  }

  async findAllAuditLogs(query: AuditLogQueryDto) {
    if (
      query.search?.trim() &&
      typeof this.repository.searchAuditLogsFts === "function"
    ) {
      return this.repository.searchAuditLogsFts(query);
    }
    return this.repository.findAllAuditLogs(query);
  }
}
