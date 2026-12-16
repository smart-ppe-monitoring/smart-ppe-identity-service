import { Request, Response, NextFunction } from "express";
import jwt from "jsonwebtoken";
import { jwtConfig } from "../config/jwt.config";
import { AppError } from "../common/errors/app-error";
import { ERROR_CODE } from "../common/errors/error-code";
import { permissionCacheService } from "../common/services/permission-cache.service";
import { jwtKeyService } from "../common/services/jwt-key.service";
import { tokenRevocationService } from "../common/services/token-revocation.service";
import { JWT_PURPOSE, JWT_ALGORITHM } from "../common/constants/jwt.constant";

export function extractTokenFromRequest(req: Request): string | undefined {
  let token: string | undefined;
  const authHeader = req.headers?.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    token = authHeader.split(" ")[1];
  }
  if (!token) {
    token = req.cookies?.accessToken;
  }

  // Chống rò rỉ JWT qua Query String:
  // Chỉ cho phép nhận token/ticket qua query string cho endpoint SSE (/stream) hoặc direct download (/download)
  const cleanPath = (
    (req.baseUrl || "") + (req.path || req.originalUrl || "")
  ).split("?")[0];
  const isAllowedQueryTokenEndpoint =
    cleanPath.endsWith("/stream") || cleanPath.endsWith("/download");

  if (!token && isAllowedQueryTokenEndpoint) {
    const queryToken = req.query?.ticket || req.query?.token;
    if (typeof queryToken === "string") {
      token = queryToken;
    }
  }
  return token;
}

export async function authMiddleware(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const cleanPath = (
    (req.baseUrl || "") + (req.path || req.originalUrl || "")
  ).split("?")[0];
  const isAllowedQueryTokenEndpoint =
    cleanPath.endsWith("/stream") || cleanPath.endsWith("/download");

  // Chặn hoàn toàn việc nhận ?token= / ?ticket= / ?access_token= ở các API thông thường
  if (
    !isAllowedQueryTokenEndpoint &&
    (req.query?.token || req.query?.ticket || req.query?.access_token)
  ) {
    next(
      new AppError(
        "Không được phép truyền token xác thực qua query string trên API thông thường để tránh rò rỉ qua log và browser history",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      ),
    );
    return;
  }

  const token = extractTokenFromRequest(req);

  if (!token) {
    next(new AppError("Unauthorized", 401, ERROR_CODE.UNAUTHORIZED));
    return;
  }

  const isStreamPath = cleanPath.endsWith("/stream");

  try {
    let payload:
      | {
          id: string;
          email: string;
          role: string;
          roleId?: string;
          siteId?: string | null;
          siteIds?: string[];
          permissions?: string[];
          mustChangePassword?: boolean;
          purpose?: string;
          type?: string;
          iat?: number;
        }
      | undefined;

    // SEC (F-01): Nếu là stream connection, ưu tiên verify bằng tempSecret dành cho short-lived SSE ticket
    if (isStreamPath) {
      try {
        payload = jwt.verify(token, jwtConfig.tempSecret, {
          algorithms: [JWT_ALGORITHM.HS256],
        }) as any;
      } catch {
        // Fallback sang accessSecret / RS256 bên dưới
      }
    }

    if (!payload) {
      payload = jwtKeyService.verifyAccessToken(token) as any;
    }

    // SEC: Token SSE ticket chỉ được dùng cho /stream, tuyệt đối không được dùng cho route khác
    if (
      payload &&
      payload.purpose === JWT_PURPOSE.SSE_STREAM_TICKET &&
      !isStreamPath
    ) {
      next(
        new AppError(
          "Token SSE ticket chỉ hợp lệ khi kết nối luồng dữ liệu /stream",
          401,
          ERROR_CODE.UNAUTHORIZED,
        ),
      );
      return;
    }

    // SEC-01: Chặn tuyệt đối token thiếu purpose hoặc token tạm thời khác (2FA / TEMP / REFRESH)
    if (
      !payload ||
      payload.purpose === JWT_PURPOSE.TWO_FACTOR ||
      payload.type === "TEMP" ||
      (payload.purpose !== JWT_PURPOSE.ACCESS &&
        !(isStreamPath && payload.purpose === JWT_PURPOSE.SSE_STREAM_TICKET))
    ) {
      next(
        new AppError(
          "Token không hợp lệ để truy cập tài nguyên được bảo vệ",
          401,
          ERROR_CODE.UNAUTHORIZED,
        ),
      );
      return;
    }

    if (payload.purpose !== JWT_PURPOSE.SSE_STREAM_TICKET) {
      const isRevoked = await tokenRevocationService.isTokenRevoked({
        userId: payload.id,
        roleId: payload.roleId,
        iat: payload.iat,
      });
      if (isRevoked) {
        next(
          new AppError(
            "Phiên đăng nhập hoặc quyền hạn đã bị thu hồi",
            401,
            ERROR_CODE.TOKEN_REVOKED,
          ),
        );
        return;
      }
    }

    // Xác thực trạng thái người dùng (cached 60s) chống dùng JWT cũ khi tài khoản bị khóa hoặc xóa mềm
    let userState: Awaited<ReturnType<typeof permissionCacheService.getUserState>>;
    try {
      userState = await permissionCacheService.getUserState(payload.id);
    } catch (err: any) {
      next(
        new AppError(
          `Không thể kiểm tra trạng thái tài khoản lúc này: ${err?.message || "Database unavailable"}`,
          503,
          ERROR_CODE.SERVICE_UNAVAILABLE,
        ),
      );
      return;
    }
    if (!userState || !userState.isActive || userState.deletedAt) {
      next(
        new AppError(
          "Tài khoản của bạn đã bị vô hiệu hóa hoặc không tồn tại",
          401,
          ERROR_CODE.UNAUTHORIZED,
        ),
      );
      return;
    }

    // SEC-16: Áp đặt cờ mustChangePassword
    // Nếu token hoặc tài khoản có mustChangePassword: true, chỉ cho phép đổi mật khẩu, lấy /auth/me hoặc đăng xuất
    const isMustChangePassword = Boolean(
      payload.mustChangePassword || userState.mustChangePassword,
    );
    const method = (req.method || "").toUpperCase();
    const isAllowedDuringPasswordChange =
      (cleanPath.endsWith("/auth/password") && method === "PUT") ||
      (cleanPath.endsWith("/auth/me") && method === "GET") ||
      (cleanPath.endsWith("/auth/logout") && method === "POST");

    if (isMustChangePassword && !isAllowedDuringPasswordChange) {
      next(
        new AppError(
          "Bạn bắt buộc phải đổi mật khẩu trước khi thực hiện các thao tác khác trên hệ thống",
          403,
          ERROR_CODE.FORBIDDEN,
        ),
      );
      return;
    }

    const userSiteIds = Array.isArray(userState.siteIds)
      ? userState.siteIds
      : Array.isArray(payload.siteIds)
        ? payload.siteIds
        : payload.siteId
          ? [payload.siteId]
          : [];
    const userSiteId =
      userSiteIds.length > 0 ? userSiteIds[0] : null;

    const effectiveRoleId = userState.roleId || payload.roleId;
    if (
      payload.purpose !== JWT_PURPOSE.SSE_STREAM_TICKET &&
      effectiveRoleId &&
      effectiveRoleId !== payload.roleId
    ) {
      const isRevokedForCurrentRole =
        await tokenRevocationService.isTokenRevoked({
          userId: payload.id,
          roleId: effectiveRoleId,
          iat: payload.iat,
        });
      if (isRevokedForCurrentRole) {
        next(
          new AppError(
            "Phiên đăng nhập hoặc quyền hạn đã bị thu hồi",
            401,
            ERROR_CODE.TOKEN_REVOKED,
          ),
        );
        return;
      }
    }

    (req as {
      verifiedTokenPermissions?: string[] | null;
      verifiedTokenRoleId?: string;
    }).verifiedTokenPermissions = Array.isArray(payload.permissions)
      ? payload.permissions
      : null;
    (req as {
      verifiedTokenPermissions?: string[] | null;
      verifiedTokenRoleId?: string;
    }).verifiedTokenRoleId = payload.roleId;

    req.user = {
      id: payload.id,
      email: payload.email,
      role: userState.roleName || payload.role,
      roleId: userState.roleId || payload.roleId,
      siteId: userSiteId,
      siteIds: userSiteIds,
      mustChangePassword: isMustChangePassword,
    };

    next();
  } catch (error) {
    if (error instanceof AppError) {
      next(error);
    } else if (error instanceof jwt.TokenExpiredError) {
      next(new AppError("Token expired", 401, ERROR_CODE.TOKEN_EXPIRED));
    } else {
      next(new AppError("Invalid token", 401, ERROR_CODE.TOKEN_INVALID));
    }
  }
}
