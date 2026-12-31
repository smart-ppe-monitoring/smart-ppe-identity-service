import { Request, Response, NextFunction } from "express";
import { AuthService } from "./auth.service";
import {
  LoginDto,
  RegisterDto,
  UpdateProfileDto,
  UpdatePasswordDto,
  ForgotPasswordDto,
  ResetPasswordDto,
  ResendVerificationDto,
  GetAvatarUploadUrlDto,
  ConfirmAvatarUploadDto,
  RequestDeactivateDto,
  ConfirmDeactivateDto,
  Enable2FADto,
  Verify2FALoginDto,
  Disable2FADto,
  RegenerateBackupCodesDto,
  GoogleLoginDto,
  GoogleAuthUrlQueryDto,
  LinkSocialAccountDto,
  UnlinkSocialAccountParamDto,
} from "./auth.dto";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import { jwtConfig } from "../../config/jwt.config";
import { envConfig } from "../../config/env.config";
import { parseDurationToMs } from "../../common/helpers/date.helper";
import { authEventsTotal } from "../../common/observability";

const ACCESS_COOKIE_MAX_AGE = parseDurationToMs(
  jwtConfig.accessExpiresIn,
  15 * 60 * 1000,
);
const REFRESH_COOKIE_MAX_AGE = parseDurationToMs(
  jwtConfig.refreshExpiresIn,
  7 * 24 * 60 * 60 * 1000,
);

export class AuthController {
  private readonly service: AuthService;

  constructor(service?: AuthService) {
    this.service = service || new AuthService();
  }

  private requireUserId(req: Request): string {
    if (!req.user?.id) {
      throw new AppError("Unauthorized", 401, ERROR_CODE.UNAUTHORIZED);
    }
    return req.user.id;
  }

  private clearAuthCookies(res: Response): void {
    const cookieOptions = {
      httpOnly: true,
      secure: envConfig.nodeEnv === "production",
      sameSite: "lax" as const,
      path: "/",
    };
    res.clearCookie("accessToken", cookieOptions);
    res.clearCookie("refreshToken", cookieOptions);
  }

  login = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as LoginDto;
      const userAgent = req.headers["user-agent"];
      const ipAddress = req.ip;
      const result = await this.service.login(body, { userAgent, ipAddress });

      // Nếu tài khoản yêu cầu 2FA, trả về thử thách kèm tempToken
      if (result.requires2FA) {
        return res.json({
          success: true,
          data: {
            requires2FA: true,
            tempToken: result.tempToken,
          },
        });
      }

      res.cookie("accessToken", result.accessToken!, {
        httpOnly: true,
        secure: envConfig.nodeEnv === "production",
        sameSite: "lax",
        path: "/",
        maxAge: ACCESS_COOKIE_MAX_AGE,
      });

      res.cookie("refreshToken", result.refreshToken!, {
        httpOnly: true,
        secure: envConfig.nodeEnv === "production",
        sameSite: "lax",
        path: "/",
        maxAge: REFRESH_COOKIE_MAX_AGE,
      });

      res.json({
        success: true,
        data: {
          accessToken: result.accessToken,
          refreshToken: result.refreshToken,
          user: result.user,
        },
      });
      authEventsTotal.inc({ action: "login", status: "success" });
    } catch (error) {
      authEventsTotal.inc({ action: "login", status: "failure" });
      next(error);
    }
  };

  me = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const result = await this.service.getMe(this.requireUserId(req));

      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  refresh = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const refreshToken = (req.body?.refreshToken ||
        req.cookies?.refreshToken) as string;

      const userAgent = req.headers["user-agent"];
      const ipAddress = req.ip;
      const result = await this.service.refresh(refreshToken, {
        userAgent,
        ipAddress,
      });

      res.cookie("accessToken", result.accessToken!, {
        httpOnly: true,
        secure: envConfig.nodeEnv === "production",
        sameSite: "lax",
        path: "/",
        maxAge: ACCESS_COOKIE_MAX_AGE,
      });

      res.cookie("refreshToken", result.refreshToken!, {
        httpOnly: true,
        secure: envConfig.nodeEnv === "production",
        sameSite: "lax",
        path: "/",
        maxAge: REFRESH_COOKIE_MAX_AGE,
      });

      res.json({
        success: true,
        data: {
          accessToken: result.accessToken,
          refreshToken: result.refreshToken,
        },
      });
      authEventsTotal.inc({ action: "refresh", status: "success" });
    } catch (error) {
      authEventsTotal.inc({ action: "refresh", status: "failure" });
      next(error);
    }
  };

  logout = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const refreshToken = req.cookies?.refreshToken || req.body?.refreshToken;
      if (refreshToken) {
        await this.service.logout(refreshToken);
      }

      this.clearAuthCookies(res);

      res.json({
        success: true,
        message: "Logged out successfully",
      });
      authEventsTotal.inc({ action: "logout", status: "success" });
    } catch (error) {
      authEventsTotal.inc({ action: "logout", status: "failure" });
      next(error);
    }
  };

  register = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as RegisterDto;
      await this.service.register(body);

      res.status(201).json({
        success: true,
        message:
          "Registration successful. Please check your email to verify your account.",
      });
      authEventsTotal.inc({ action: "register", status: "success" });
    } catch (error) {
      authEventsTotal.inc({ action: "register", status: "failure" });
      next(error);
    }
  };

  verifyEmail = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const token =
        (typeof req.body?.token === "string" && req.body.token) ||
        (req.query?.token as string);
      await this.service.verifyEmail(token);

      res.json({
        success: true,
        message: "Email verified successfully. You can now log in.",
      });
    } catch (error) {
      next(error);
    }
  };

  updateProfile = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as UpdateProfileDto;
      await this.service.updateProfile(this.requireUserId(req), body);

      res.json({
        success: true,
        message: "Profile updated successfully",
      });
    } catch (error) {
      next(error);
    }
  };

  updatePassword = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as UpdatePasswordDto;
      await this.service.updatePassword(this.requireUserId(req), body, {
        ipAddress: req.ip,
        userAgent: req.headers?.["user-agent"],
      });

      this.clearAuthCookies(res);

      res.json({
        success: true,
        message: "Password updated successfully",
      });
    } catch (error) {
      next(error);
    }
  };

  forgotPassword = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as ForgotPasswordDto;
      await this.service.forgotPassword(body, {
        ipAddress: req.ip || (req.socket?.remoteAddress as string | undefined),
        userAgent: req.headers?.["user-agent"],
      });

      res.json({
        success: true,
        message: "Password reset link sent to your email",
      });
    } catch (error) {
      next(error);
    }
  };

  resetPassword = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as ResetPasswordDto;
      await this.service.resetPassword(body, {
        ipAddress: req.ip,
        userAgent: req.headers?.["user-agent"],
      });

      this.clearAuthCookies(res);

      res.json({
        success: true,
        message: "Password has been reset successfully",
      });
    } catch (error) {
      next(error);
    }
  };

  resendVerification = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const body = req.body as ResendVerificationDto;
      await this.service.resendVerification(body);

      res.json({
        success: true,
        message: "Verification email sent successfully",
      });
    } catch (error) {
      next(error);
    }
  };

  getSessions = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const currentToken =
        req.cookies?.refreshToken ||
        (req.headers["x-refresh-token"] as string | undefined) ||
        req.body?.refreshToken;
      const result = await this.service.getActiveSessions(
        this.requireUserId(req),
        currentToken,
      );
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  revokeSession = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const { id } = req.params;
      await this.service.revokeSession(this.requireUserId(req), id);
      res.json({
        success: true,
        message: "Session revoked successfully",
      });
    } catch (error) {
      next(error);
    }
  };

  revokeOtherSessions = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const currentToken =
        req.body?.refreshToken ||
        req.cookies?.refreshToken ||
        (req.headers["x-refresh-token"] as string | undefined);
      await this.service.revokeAllOtherSessions(this.requireUserId(req), currentToken);
      res.json({
        success: true,
        message: "All other sessions revoked successfully",
      });
    } catch (error) {
      next(error);
    }
  };

  /**
   * Bước 1: Trả về presigned PUT URL để client upload avatar trực tiếp lên R2.
   * Client phải tự crop ảnh trước khi PUT lên uploadUrl.
   */
  getAvatarUploadUrl = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const body = req.body as GetAvatarUploadUrlDto;
      const result = await this.service.getAvatarUploadUrl(this.requireUserId(req), body);

      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  /**
   * Bước 2: Xác nhận client đã upload xong và lưu URL avatar mới vào DB.
   */
  confirmAvatarUpload = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const body = req.body as ConfirmAvatarUploadDto;
      const avatarUrl = await this.service.confirmAvatarUpload(
        this.requireUserId(req),
        body,
      );

      res.json({
        success: true,
        data: { avatarUrl },
      });
    } catch (error) {
      next(error);
    }
  };

  requestDeactivate = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const body = req.body as RequestDeactivateDto;
      const ipAddress = req.ip;
      const userAgent = req.headers["user-agent"];
      await this.service.requestDeactivate(this.requireUserId(req), body, {
        ipAddress,
        userAgent,
      });

      res.json({
        success: true,
        message:
          "Yêu cầu vô hiệu hóa tài khoản đã được tiếp nhận. Vui lòng kiểm tra email để xác nhận (hạn 15 phút).",
      });
    } catch (error) {
      next(error);
    }
  };

  confirmDeactivate = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const body = req.body as ConfirmDeactivateDto;
      const ipAddress = req.ip;
      const userAgent = req.headers["user-agent"];
      await this.service.confirmDeactivate(body, { ipAddress, userAgent });

      // Xóa cookies xác thực nếu có với options đồng nhất
      this.clearAuthCookies(res);

      res.json({
        success: true,
        message:
          "Tài khoản của bạn đã được vô hiệu hóa thành công. Toàn bộ phiên đăng nhập đã bị hủy.",
      });
    } catch (error) {
      next(error);
    }
  };

  setup2FA = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const result = await this.service.setup2FA(this.requireUserId(req));
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  enable2FA = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as Enable2FADto;
      const ipAddress = req.ip;
      const userAgent = req.headers["user-agent"];
      const currentRefreshToken =
        req.cookies?.refreshToken ||
        (req.headers["x-refresh-token"] as string) ||
        (req.body as any)?.refreshToken;
      const result = await this.service.enable2FA(this.requireUserId(req), body, {
        ipAddress,
        userAgent,
        currentRefreshToken,
      });

      res.json({
        success: true,
        message:
          "Kích hoạt xác thực 2 bước (2FA) thành công. Các phiên đăng nhập khác đã được thu hồi.",
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  verify2FALogin = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as Verify2FALoginDto;
      const userAgent = req.headers["user-agent"];
      const ipAddress = req.ip;
      const result = await this.service.verify2FALogin(body, {
        userAgent,
        ipAddress,
      });

      res.cookie("accessToken", result.accessToken!, {
        httpOnly: true,
        secure: envConfig.nodeEnv === "production",
        sameSite: "lax",
        path: "/",
        maxAge: ACCESS_COOKIE_MAX_AGE,
      });

      res.cookie("refreshToken", result.refreshToken!, {
        httpOnly: true,
        secure: envConfig.nodeEnv === "production",
        sameSite: "lax",
        path: "/",
        maxAge: REFRESH_COOKIE_MAX_AGE,
      });

      res.json({
        success: true,
        data: {
          accessToken: result.accessToken,
          refreshToken: result.refreshToken,
          user: result.user,
        },
      });
      authEventsTotal.inc({ action: "login", status: "success" });
    } catch (error) {
      authEventsTotal.inc({ action: "login", status: "failure" });
      next(error);
    }
  };

  disable2FA = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as Disable2FADto;
      const ipAddress = req.ip;
      const userAgent = req.headers["user-agent"];
      const currentRefreshToken =
        req.cookies?.refreshToken ||
        (req.headers["x-refresh-token"] as string) ||
        (req.body as any)?.refreshToken;
      await this.service.disable2FA(this.requireUserId(req), body, {
        ipAddress,
        userAgent,
        currentRefreshToken,
      });

      res.json({
        success: true,
        message:
          "Đã tắt xác thực 2 bước (2FA) thành công. Các phiên đăng nhập khác đã được thu hồi.",
      });
    } catch (error) {
      next(error);
    }
  };

  regenerateBackupCodes = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const body = req.body as RegenerateBackupCodesDto;
      const ipAddress = req.ip;
      const userAgent = req.headers["user-agent"];
      const result = await this.service.regenerateBackupCodes(
        this.requireUserId(req),
        body,
        { ipAddress, userAgent },
      );

      res.json({
        success: true,
        message: "Tái tạo mã dự phòng 2FA thành công",
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  googleLogin = async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as GoogleLoginDto;
      const userAgent = req.headers["user-agent"];
      const ipAddress = req.ip;
      const result = await this.service.googleLogin(body, {
        userAgent,
        ipAddress,
      });

      // Nếu tài khoản yêu cầu 2FA, trả về thử thách kèm tempToken
      if (result.requires2FA) {
        return res.json({
          success: true,
          data: {
            requires2FA: true,
            tempToken: result.tempToken,
          },
        });
      }

      res.cookie("accessToken", result.accessToken!, {
        httpOnly: true,
        secure: envConfig.nodeEnv === "production",
        sameSite: "lax",
        path: "/",
        maxAge: ACCESS_COOKIE_MAX_AGE,
      });

      res.cookie("refreshToken", result.refreshToken!, {
        httpOnly: true,
        secure: envConfig.nodeEnv === "production",
        sameSite: "lax",
        path: "/",
        maxAge: REFRESH_COOKIE_MAX_AGE,
      });

      res.json({
        success: true,
        data: {
          accessToken: result.accessToken,
          refreshToken: result.refreshToken,
          user: result.user,
        },
      });
      authEventsTotal.inc({ action: "login", status: "success" });
    } catch (error) {
      authEventsTotal.inc({ action: "login", status: "failure" });
      next(error);
    }
  };

  getGoogleAuthUrl = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const query = req.query as unknown as GoogleAuthUrlQueryDto;
      const result = this.service.getGoogleAuthUrl(query);

      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  getSocialAccounts = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const result = await this.service.getSocialAccounts(this.requireUserId(req));
      res.json({
        success: true,
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  linkSocialAccount = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const body = req.body as LinkSocialAccountDto;
      const userAgent = req.headers["user-agent"];
      const ipAddress = req.ip;
      const result = await this.service.linkSocialAccount(this.requireUserId(req), body, {
        userAgent,
        ipAddress,
      });

      res.json({
        success: true,
        message: "Liên kết tài khoản Google thành công",
        data: result,
      });
    } catch (error) {
      next(error);
    }
  };

  unlinkSocialAccount = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ) => {
    try {
      const { provider } = req.params as unknown as UnlinkSocialAccountParamDto;
      const userAgent = req.headers["user-agent"];
      const ipAddress = req.ip;
      await this.service.unlinkSocialAccount(this.requireUserId(req), provider, {
        userAgent,
        ipAddress,
      });

      res.json({
        success: true,
        message: `Đã hủy liên kết tài khoản ${provider} thành công`,
      });
    } catch (error) {
      next(error);
    }
  };
}
