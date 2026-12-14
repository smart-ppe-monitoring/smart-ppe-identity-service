export interface UserQueryDto {
  search?: string;
  email?: string;
  fullName?: string;
  roleName?: string;
  siteId?: string;
  excludeSiteId?: string;
  isActive?: boolean;
  isDeleted?: boolean;
  twoFactorEnabled?: boolean;
  isLocked?: boolean;
  sortBy?: "createdAt" | "email" | "fullName";
  order?: "asc" | "desc";
  page?: number;
  limit?: number;
  allowedSiteIds?: string[];
  excludeRoles?: string[];
}

export interface UserSummaryDto {
  total: number;
  active: number;
  twoFactor: number;
  locked: number;
  byRole: Record<string, number>;
}

export interface CreateUserDto {
  email: string;
  password: string;
  roleId: string;
  fullName?: string;
  phoneNumber?: string;
  siteIds?: string[];
  mustChangePassword?: boolean;
}

export interface UpdateUserDto {
  isActive?: boolean;
  fullName?: string;
  phoneNumber?: string | null;
  siteIds?: string[];
}

export interface AssignUserSitesDto {
  siteIds: string[];
}

export interface AdminResetPasswordDto {
  newPassword?: string;
  mustChangePassword?: boolean;
}

export interface UserResponseDto {
  id: string;
  email: string | null;
  fullName?: string | null;
  avatarUrl?: string | null;
  phoneNumber?: string | null;
  roleId: string;
  role?: {
    id: string;
    name: string;
  };
  siteIds: string[];
  isActive: boolean;
  twoFactorEnabled?: boolean;
  mustChangePassword?: boolean;
  failedLoginAttempts?: number;
  lockedUntil?: Date | null;
  deletedAt?: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface AdminResetPasswordResponseDto extends UserResponseDto {
  temporaryPassword?: string;
}

export interface SiteStaffQueryDto {
  siteId: string;
}

export interface SiteStaffItemDto {
  id: string;
  fullName: string | null;
  email: string | null;
  phoneNumber: string | null;
  role: {
    name: string;
  };
  siteIds: string[];
  isActive: boolean;
}

export interface InternalActiveRecipientIdsQueryDto {
  cursor?: string;
  limit?: number;
}

export interface InternalActiveRecipientIdsResponseDto {
  ids: string[];
  nextCursor: string | null;
}
