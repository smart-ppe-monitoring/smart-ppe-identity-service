import {
  SystemConfigRepository,
  systemConfigRepository,
} from "./system-config.repository";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import {
  CreateSystemConfigDto,
  UpdateSystemConfigDto,
  SystemConfigItemDto,
  SystemConfigQueryDto,
  ToggleFeatureFlagDto,
} from "./system-config.dto";
import {
  DEFAULT_SYSTEM_CONFIGS,
  SYSTEM_CONFIG_CATEGORY,
  SYSTEM_CONFIG_PUBSUB_CHANNEL,
  SYSTEM_CONFIG_REDACTED_VALUE,
} from "../../common/constants/system-config.constant";
import {
  CRON_CONFIG_CATEGORY,
  CRON_CONFIG_KEY_PREFIX,
} from "../../common/constants/cron.constant";
import {
  AUDIT_ACTION,
  AUDIT_TARGET_TYPE,
} from "../../common/constants/audit-log.constant";
import { envConfig } from "../../config/env.config";
import { sseManagerService } from "../../common/services/sse-manager.service";
import IORedis from "ioredis";

interface CacheEntry {
  value: unknown;
  isPublic: boolean;
  category: string;
  expiresAt: number;
}

const isTestEnv =
  process.env.NODE_ENV === "test" ||
  process.argv.some((arg) => arg.includes("test")) ||
  process.env.npm_lifecycle_event === "test";

const SENSITIVE_CONFIG_KEY_REGEX =
  /(secret|password|token|api_?key|private_?key|credential|smtp_?pass|passphrase)/i;

export function isReservedCronConfig(config: {
  key?: string | null;
  category?: string | null;
}): boolean {
  const keyStartsWithCron =
    typeof config.key === "string" &&
    config.key.startsWith(CRON_CONFIG_KEY_PREFIX);
  return keyStartsWithCron || config.category === CRON_CONFIG_CATEGORY;
}

export function isSensitiveSystemConfig(config: {
  key?: string | null;
  isPublic?: boolean | null;
  category?: string | null;
}): boolean {
  return (
    config.isPublic === false ||
    config.category === SYSTEM_CONFIG_CATEGORY.SECURITY ||
    (typeof config.key === "string" &&
      SENSITIVE_CONFIG_KEY_REGEX.test(config.key))
  );
}

export function isMaskedPlaceholderValue(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  return trimmed === SYSTEM_CONFIG_REDACTED_VALUE || /^\*{3,}$/.test(trimmed);
}

export function maskSecurityConfigForViewer<
  T extends {
    key?: string | null;
    isPublic?: boolean | null;
    category?: string | null;
    value: unknown;
  },
>(item: T, canViewSensitive = true): T {
  if (!canViewSensitive && isSensitiveSystemConfig(item)) {
    return {
      ...item,
      value: SYSTEM_CONFIG_REDACTED_VALUE,
    };
  }
  return item;
}

export function parseBooleanFlag(value: unknown, defaultState = true): boolean {
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value !== 0;
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();
    if (["false", "0", "off", "no", ""].includes(normalized)) return false;
    if (["true", "1", "on", "yes"].includes(normalized)) return true;
    return defaultState;
  }
  if (value && typeof value === "object" && "enabled" in value) {
    return parseBooleanFlag(
      (value as { enabled?: unknown }).enabled,
      defaultState,
    );
  }
  return value === undefined || value === null ? defaultState : Boolean(value);
}

export class SystemConfigService {
  private cache = new Map<string, CacheEntry>();
  private readonly TTL_MS = 5 * 60 * 1000; // 5 minutes cache
  private redisPublisher?: IORedis;
  private redisSubscriber?: IORedis;
  private isRedisAvailable = false;

  constructor(
    private readonly repository: SystemConfigRepository = systemConfigRepository,
  ) {
    if (!isTestEnv && envConfig.redis.enabled) {
      this.initRedisPubSub();
    }
  }

  private initRedisPubSub(): void {
    try {
      const redisOptions = {
        host: envConfig.redis.host,
        port: envConfig.redis.port,
        password: envConfig.redis.password,
        maxRetriesPerRequest: null,
        enableReadyCheck: false,
        lazyConnect: true,
        retryStrategy: (times: number) => Math.min(times * 500, 10_000),
      };

      this.redisPublisher = new IORedis(redisOptions);
      this.redisSubscriber = new IORedis(redisOptions);

      const subscribeChannel = () => {
        this.isRedisAvailable = true;
        this.redisSubscriber?.subscribe(SYSTEM_CONFIG_PUBSUB_CHANNEL, (err) => {
          if (err) {
            console.error(
              "[SystemConfigService] Redis subscribe error:",
              err.message,
            );
          }
        });
      };

      this.redisSubscriber.on("ready", subscribeChannel);
      this.redisSubscriber.on("connect", subscribeChannel);
      this.redisPublisher.on("ready", () => {
        this.isRedisAvailable = true;
      });
      this.redisSubscriber.on("close", () => {
        this.isRedisAvailable = false;
      });
      this.redisPublisher.on("close", () => {
        this.isRedisAvailable = false;
      });

      this.redisSubscriber.on("message", (channel, message) => {
        if (channel === SYSTEM_CONFIG_PUBSUB_CHANNEL) {
          try {
            const data = JSON.parse(message);
            if (data?.key) {
              this.cache.delete(data.key);
            } else {
              this.cache.clear();
            }
          } catch {
            this.cache.clear();
          }
        }
      });

      this.redisPublisher.on("error", () => {
        this.isRedisAvailable = false;
      });

      this.redisSubscriber.on("error", () => {
        this.isRedisAvailable = false;
      });

      this.redisSubscriber.connect().catch(() => {
        this.isRedisAvailable = false;
      });
      this.redisPublisher.connect().catch(() => {
        this.isRedisAvailable = false;
      });
    } catch {
      this.isRedisAvailable = false;
    }
  }

  /**
   * Seed/Đảm bảo các cấu hình và feature flags mặc định tồn tại trong cơ sở dữ liệu.
   */
  async ensureDefaultConfigs(): Promise<void> {
    for (const item of DEFAULT_SYSTEM_CONFIGS) {
      const existing = await this.repository.findByKey(item.key);
      if (!existing) {
        await this.repository.create({
          key: item.key,
          value: item.value,
          description: item.description,
          category: item.category,
          isPublic: item.isPublic,
        });
      } else if (item.isPublic && !existing.isPublic) {
        await this.repository.update(item.key, { isPublic: true });
        this.cache.delete(item.key);
      }
    }
  }

  /**
   * Lấy bản ghi cấu hình đầy đủ theo key.
   */
  async findByKey(
    key: string,
    options?: { canViewSensitive?: boolean },
  ): Promise<SystemConfigItemDto> {
    if (isReservedCronConfig({ key })) {
      throw new AppError(
        `System configuration '${key}' not found`,
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }
    const config = await this.repository.findByKey(key);
    if (!config || isReservedCronConfig(config)) {
      throw new AppError(
        `System configuration '${key}' not found`,
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }
    return maskSecurityConfigForViewer(
      config,
      options?.canViewSensitive ?? true,
    );
  }

  /**
   * Lấy giá trị cấu hình theo key (có cache).
   */
  async get<T = unknown>(key: string, defaultValue?: T): Promise<T> {
    const cached = this.cache.get(key);
    if (cached && Date.now() < cached.expiresAt) {
      return cached.value as T;
    }

    const config = await this.repository.findByKey(key);
    if (!config) {
      if (defaultValue !== undefined) return defaultValue;
      throw new AppError(
        `System configuration '${key}' not found`,
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }

    this.cache.set(key, {
      value: config.value,
      isPublic: config.isPublic,
      category: config.category,
      expiresAt: Date.now() + this.TTL_MS,
    });

    return config.value as T;
  }

  /**
   * Kiểm tra trạng thái Feature Flag (boolean).
   */
  async isFeatureEnabled(
    flagKey: string,
    defaultState = true,
  ): Promise<boolean> {
    try {
      const val = await this.get<unknown>(flagKey, defaultState);
      return parseBooleanFlag(val, defaultState);
    } catch {
      return defaultState;
    }
  }

  /**
   * Lấy toàn bộ các cấu hình công khai (dành cho client/frontend).
   */
  async getPublicConfigs(): Promise<Record<string, unknown>> {
    const publicConfigs = await this.repository.findPublicConfigs();
    const result: Record<string, unknown> = {};
    for (const c of publicConfigs) {
      result[c.key] = c.value;
    }
    return result;
  }

  /**
   * Lấy danh sách cấu hình theo bộ lọc (dành cho Admin).
   */
  async findAll(
    query: SystemConfigQueryDto,
    options?: { canViewSensitive?: boolean },
  ) {
    const canViewSensitive = options?.canViewSensitive ?? true;
    const result = await this.repository.findAll(query);
    if (canViewSensitive) {
      return result;
    }
    if (Array.isArray(result)) {
      return result.map((item) =>
        maskSecurityConfigForViewer(item, canViewSensitive),
      );
    }
    if (result && Array.isArray((result as any).data)) {
      return {
        ...result,
        data: (result as any).data.map((item: any) =>
          maskSecurityConfigForViewer(item, canViewSensitive),
        ),
      };
    }
    return result;
  }

  /**
   * Tạo mới một cấu hình hoặc feature flag.
   */
  async create(
    data: CreateSystemConfigDto,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    if (isReservedCronConfig({ key: data.key, category: data.category })) {
      throw new AppError(
        `Configuration key '${data.key}' is reserved for scheduled cron jobs and must be managed via /cron/jobs`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (
      data.isPublic === true &&
      (data.category === SYSTEM_CONFIG_CATEGORY.SECURITY ||
        SENSITIVE_CONFIG_KEY_REGEX.test(data.key))
    ) {
      throw new AppError(
        `Không được phép đặt công khai (isPublic=true) cho cấu hình bảo mật hoặc chứa bí mật '${data.key}'`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if (isMaskedPlaceholderValue(data.value)) {
      throw new AppError(
        "Giá trị cấu hình không được sử dụng chuỗi giữ chỗ đã che ([REDACTED] hoặc ***)",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const existing = await this.repository.findByKey(data.key);
    if (existing) {
      throw new AppError(
        `Configuration key '${data.key}' already exists`,
        409,
        ERROR_CODE.DUPLICATE_ENTRY,
      );
    }

    const created = await this.repository.create(data);
    this.invalidateCache(data.key, created.isPublic ? created.value : undefined);

    const sensitive = isSensitiveSystemConfig(created);

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.CREATE_SYSTEM_CONFIG,
      targetType: AUDIT_TARGET_TYPE.SYSTEM_CONFIG,
      targetId: created.id,
      details: {
        key: created.key,
        value: sensitive ? SYSTEM_CONFIG_REDACTED_VALUE : created.value,
        category: created.category,
        isPublic: created.isPublic,
      },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    return created;
  }

  /**
   * Cập nhật cấu hình hoặc feature flag.
   */
  async update(
    key: string,
    data: UpdateSystemConfigDto,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    if (isReservedCronConfig({ key })) {
      throw new AppError(
        `Configuration key '${key}' not found`,
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }
    const existing = await this.repository.findByKey(key);
    if (!existing || isReservedCronConfig(existing)) {
      throw new AppError(
        `Configuration key '${key}' not found`,
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }
    if (isReservedCronConfig({ category: data.category })) {
      throw new AppError(
        `Category '${CRON_CONFIG_CATEGORY}' is reserved for scheduled cron jobs`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const effectiveCategory = data.category ?? existing.category;
    const effectiveIsPublic = data.isPublic ?? existing.isPublic;
    if (
      effectiveIsPublic === true &&
      (effectiveCategory === SYSTEM_CONFIG_CATEGORY.SECURITY ||
        SENSITIVE_CONFIG_KEY_REGEX.test(key))
    ) {
      throw new AppError(
        `Không được phép đặt công khai (isPublic=true) cho cấu hình bảo mật hoặc chứa bí mật '${key}'`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    if ("value" in data && isMaskedPlaceholderValue(data.value)) {
      throw new AppError(
        "Không chấp nhận ghi đè giá trị cấu hình bằng chuỗi giữ chỗ đã che ([REDACTED] hoặc ***)",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const updated = await this.repository.update(key, data);
    this.invalidateCache(key, updated.isPublic ? updated.value : undefined);

    const isPreviousSensitive = isSensitiveSystemConfig(existing);
    const isUpdatedSensitive = isSensitiveSystemConfig(updated);
    const sanitizedUpdated: UpdateSystemConfigDto = { ...data };
    if (isUpdatedSensitive && "value" in sanitizedUpdated) {
      sanitizedUpdated.value = SYSTEM_CONFIG_REDACTED_VALUE;
    }

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.UPDATE_SYSTEM_CONFIG,
      targetType: AUDIT_TARGET_TYPE.SYSTEM_CONFIG,
      targetId: updated.id,
      details: {
        key,
        previous: {
          value: isPreviousSensitive
            ? SYSTEM_CONFIG_REDACTED_VALUE
            : existing.value,
          category: existing.category,
          isPublic: existing.isPublic,
        },
        updated: sanitizedUpdated,
      },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    return updated;
  }

  /**
   * Bật/tắt nhanh một Feature Flag.
   */
  async toggleFeatureFlag(
    key: string,
    data: ToggleFeatureFlagDto,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    if (isReservedCronConfig({ key })) {
      throw new AppError(
        `Configuration key '${key}' is reserved for scheduled cron jobs and must be managed via /cron/jobs`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const existing = await this.repository.findByKey(key);
    if (existing && isReservedCronConfig(existing)) {
      throw new AppError(
        `Configuration key '${key}' is reserved for scheduled cron jobs and must be managed via /cron/jobs`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }
    if (
      existing &&
      existing.category !== SYSTEM_CONFIG_CATEGORY.FEATURE_FLAG
    ) {
      throw new AppError(
        `Không thể chuyển đổi khóa cấu hình '${key}' (${existing.category}) thành Feature Flag`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const defaultConfig = DEFAULT_SYSTEM_CONFIGS.find((item) => item.key === key);

    let record = existing;
    if (!record) {
      // Tự động tạo nếu flag chưa có trong DB
      record = await this.repository.create({
        key,
        value: data.enabled,
        description: data.description || "Feature Flag",
        category: SYSTEM_CONFIG_CATEGORY.FEATURE_FLAG,
        isPublic: defaultConfig ? defaultConfig.isPublic : false,
      });
    } else {
      record = await this.repository.update(key, {
        value: data.enabled,
        category: SYSTEM_CONFIG_CATEGORY.FEATURE_FLAG,
        description: data.description ?? record.description ?? undefined,
        ...(defaultConfig?.isPublic && !record.isPublic
          ? { isPublic: true }
          : {}),
      });
    }

    this.invalidateCache(key, record.isPublic ? record.value : undefined);

    // Broadcast SSE event
    sseManagerService.broadcast({
      type: "system:feature_toggle",
      data: { key, enabled: data.enabled },
    });

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.TOGGLE_FEATURE_FLAG,
      targetType: AUDIT_TARGET_TYPE.SYSTEM_CONFIG,
      targetId: record.id,
      details: { key, enabled: data.enabled },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });

    return record;
  }

  /**
   * Xóa cấu hình.
   */
  async delete(
    key: string,
    context?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ) {
    if (isReservedCronConfig({ key })) {
      throw new AppError(
        `Configuration key '${key}' not found`,
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }
    const existing = await this.repository.findByKey(key);
    if (!existing || isReservedCronConfig(existing)) {
      throw new AppError(
        `Configuration key '${key}' not found`,
        404,
        ERROR_CODE.NOT_FOUND,
      );
    }

    await this.repository.delete(key);
    this.invalidateCache(key);

    await this.repository.createAuditLog({
      actorId: context?.actorId,
      action: AUDIT_ACTION.DELETE_SYSTEM_CONFIG,
      targetType: AUDIT_TARGET_TYPE.SYSTEM_CONFIG,
      targetId: existing.id,
      details: { key },
      ipAddress: context?.ipAddress,
      userAgent: context?.userAgent,
    });
  }

  /**
   * Xóa cache cục bộ và broadcast tới Redis cluster.
   */
  invalidateCache(key?: string, value?: unknown): void {
    if (key) {
      this.cache.delete(key);
    } else {
      this.cache.clear();
    }

    if (this.isRedisAvailable && this.redisPublisher) {
      this.redisPublisher
        .publish(
          SYSTEM_CONFIG_PUBSUB_CHANNEL,
          JSON.stringify({
            key,
            ...(value !== undefined ? { value } : {}),
            timestamp: Date.now(),
          }),
        )
        .catch(() => {});
    }
  }

  clearCache(): void {
    this.cache.clear();
  }

  async close(): Promise<void> {
    this.cache.clear();
    if (this.redisSubscriber) {
      this.redisSubscriber.disconnect();
      this.redisSubscriber = undefined;
    }
    if (this.redisPublisher) {
      this.redisPublisher.disconnect();
      this.redisPublisher = undefined;
    }
  }
}

export const systemConfigService = new SystemConfigService();
