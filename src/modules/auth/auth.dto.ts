export interface LoginDto {
  email: string;
  password: string;
}

export interface RegisterDto {
  email: string;
  password: string;
  fullName?: string;
}

export interface AuthTokensDto {
  accessToken: string;
  refreshToken: string;
}

export interface MeDto {
  id: string;
  email: string | null;
  fullName: string | null;
  avatarUrl: string | null;
  phoneNumber: string | null;
  role: string;
  roleId: string;
  siteId?: string | null;
  siteIds: string[];
  permissions: string[];
  isActive: boolean;
  emailVerifiedAt: Date | null;
  hasPassword: boolean;
  twoFactorEnabled: boolean;
  mustChangePassword?: boolean;
  createdAt: Date;
}

export interface LoginResponseDto {
  accessToken?: string;
  refreshToken?: string;
  user?: {
    id: string;
    email: string | null;
    fullName: string | null;
    role: string;
    roleId: string;
    siteId?: string | null;
    siteIds?: string[];
    permissions: string[];
    mustChangePassword?: boolean;
  };
  requires2FA?: boolean;
  tempToken?: string;
}

export interface UpdateProfileDto {
  fullName?: string;
  avatarUrl?: string | null;
  phoneNumber?: string | null;
}

export interface UpdatePasswordDto {
  oldPassword?: string;
  newPassword: string;
}

export interface ForgotPasswordDto {
  email: string;
}

export interface ResetPasswordDto {
  token: string;
  newPassword: string;
}

export interface ResendVerificationDto {
  email: string;
}

export interface GetAvatarUploadUrlDto {
  contentType: string;
  fileSize?: number;
}

export interface GetAvatarUploadUrlResponseDto {
  uploadUrl: string;
  publicUrl: string;
  key: string;
  expiresIn: number;
}

export interface ConfirmAvatarUploadDto {
  key: string;
}

export interface RequestDeactivateDto {
  password: string;
  reason?: string;
}

export interface ConfirmDeactivateDto {
  token: string;
}

export interface Setup2FAResponseDto {
  secret: string;
  otpauthUrl: string;
}

export interface Enable2FADto {
  secret?: string;
  code: string;
}

export interface Enable2FAResponseDto {
  backupCodes: string[];
}

export interface Verify2FALoginDto {
  tempToken: string;
  code: string;
}

export interface Disable2FADto {
  password?: string;
  code: string;
}

export interface RegenerateBackupCodesDto {
  password?: string;
  code: string;
}

export interface GoogleLoginDto {
  idToken?: string;
  code?: string;
  redirectUri?: string;
  codeVerifier?: string;
}

export interface GoogleAuthUrlQueryDto {
  redirectUri?: string;
  state?: string;
  codeChallenge?: string;
  codeChallengeMethod?: "S256";
}

export interface GoogleAuthUrlResponseDto {
  url: string;
}

export interface LinkSocialAccountDto {
  provider?: "GOOGLE" | "ZALO";
  idToken?: string;
  code?: string;
  redirectUri?: string;
  codeVerifier?: string;
}

export interface SocialAccountDto {
  id: string;
  provider: string;
  providerUserId: string;
  createdAt: Date;
}

export interface UnlinkSocialAccountParamDto {
  provider: "GOOGLE" | "ZALO";
}
