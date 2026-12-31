import { envConfig } from "../config/env.config";
import { GATEWAY_HEADERS } from "../common/constants/gateway.constant";
import { buildTraceHeaders } from "../common/helpers/trace-context.helper";
import { AppError } from "../common/errors/app-error";
import { ERROR_CODE } from "../common/errors/error-code";

const isTestEnv =
  process.env.NODE_ENV === "test" ||
  Boolean(process.env.NODE_TEST_CONTEXT) ||
  process.argv.some((arg) => arg.includes("test"));

export class SiteServiceClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly enforceInTest: boolean;

  constructor(
    baseUrl?: string,
    timeoutMs = 4000,
    options?: { enforceInTest?: boolean },
  ) {
    this.baseUrl = (baseUrl || envConfig.site.serviceUrl).replace(/\/+$/, "");
    this.timeoutMs = timeoutMs;
    this.enforceInTest = options?.enforceInTest ?? false;
  }

  /**
   * Kiểm tra danh sách siteIds có thực sự tồn tại trên Site Service hay không (fail-closed -> 503 nếu Site Service không phản hồi).
   */
  async assertSitesExist(siteIds: string[], requestId?: string): Promise<void> {
    const uniqueIds = Array.from(new Set(siteIds.filter(Boolean)));
    if (uniqueIds.length === 0) return;

    if (isTestEnv && !this.enforceInTest) {
      return;
    }

    const url = `${this.baseUrl}/api/v1/sites/internal/exists`;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);

    const headers: Record<string, string> = buildTraceHeaders(
      {
        "Content-Type": "application/json",
        [GATEWAY_HEADERS.REQUEST_ID]: requestId || `req-identity-${Date.now()}`,
      },
      requestId,
    );
    if (envConfig.internalService.token) {
      headers[GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN] =
        envConfig.internalService.token;
    }
    if (envConfig.gateway.internalSecret) {
      headers[GATEWAY_HEADERS.INTERNAL_SECRET] = envConfig.gateway.internalSecret;
    }

    let response: Response;
    let body: {
      data?: { exists?: boolean; missingIds?: string[] };
      exists?: boolean;
      missingIds?: string[];
    };
    try {
      response = await fetch(url, {
        method: "POST",
        signal: controller.signal,
        headers,
        body: JSON.stringify({ siteIds: uniqueIds }),
      });

      if (!response.ok) {
        throw new AppError(
          `Site Service trả về lỗi (${response.status}) khi xác thực công trường`,
          503,
          ERROR_CODE.SERVICE_UNAVAILABLE,
        );
      }

      body = (await response.json()) as {
        data?: { exists?: boolean; missingIds?: string[] };
        exists?: boolean;
        missingIds?: string[];
      };
    } catch (err: unknown) {
      if (err instanceof AppError) {
        throw err;
      }
      throw new AppError(
        `Không thể xác thực danh sách công trường với Site Service: ${(err as Error)?.message || "Connection failed"}`,
        503,
        ERROR_CODE.SERVICE_UNAVAILABLE,
      );
    } finally {
      clearTimeout(timeout);
    }
    const payload = body?.data ?? body;
    const missingIds = Array.isArray(payload?.missingIds)
      ? payload.missingIds
      : [];

    if (payload?.exists === false || missingIds.length > 0) {
      throw new AppError(
        `Công trường không tồn tại trong hệ thống: ${missingIds.join(", ")}`,
        400,
        ERROR_CODE.SITE_NOT_FOUND,
      );
    }
  }
}

export const siteServiceClient = new SiteServiceClient();
