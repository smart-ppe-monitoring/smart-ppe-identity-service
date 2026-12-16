import crypto from "node:crypto";
import IORedis from "ioredis";
import { CronRepository, cronRepository } from "./cron.repository";
import { AppError } from "../../common/errors/app-error";
import { ERROR_CODE } from "../../common/errors/error-code";
import { R2Service } from "../../common/services/r2.service";
import { notificationDispatcher } from "../../common/services/notification-dispatcher.service";
import { envConfig } from "../../config/env.config";
import { GATEWAY_HEADERS } from "../../common/constants/gateway.constant";
import { getSharedRateLimitRedisClient } from "../../middlewares/rate-limit.middleware";
import {
  CRON_JOB_NAMES,
  CRON_JOB_STATUS,
  CRON_LOCK_KEY_PREFIX,
  CRON_LOCK_TTL_MS,
  CRON_PUBSUB_CHANNEL,
  CRON_TRIGGER_SOURCE,
  CronJobName,
  CronJobStatus,
  CronScheduleConfig,
  DEFAULT_CRON_PARAMS,
  DEFAULT_CRON_SCHEDULES,
  DEFAULT_AUDIT_LOG_RETENTION_DAYS,
  DEFAULT_UNCONFIRMED_UPLOAD_MAX_AGE_HOURS,
  DEFAULT_PUBLISHED_OUTBOX_RETENTION_DAYS,
  buildCronFromSchedule,
  formatCronScheduleLabel,
  parseScheduleFromCron,
} from "../../common/constants/cron.constant";
import {
  AUDIT_ACTION,
  AUDIT_TARGET_TYPE,
} from "../../common/constants/audit-log.constant";
import {
  EMAIL_TEMPLATE_KEY,
  NOTIFICATION_CHANNEL,
} from "../../common/constants/notification.constant";
import {
  formatVietnamDate,
  getVietnamDayRange,
} from "../../common/helpers/date.helper";
import {
  ActivitySummaryStatsDto,
  CronJobDefaultParamsDto,
  CronJobExecutionResultDto,
  CronJobItemDto,
  CronJobLastExecutionDto,
  StoredCronJobConfig,
  ToggleCronJobResultDto,
  UpdateCronJobDto,
} from "./cron.dto";
import { CronQueueService, cronQueue } from "../../common/queues/cron.queue";
import {
  OutboxRepository,
  outboxRepository,
} from "../../common/repositories/outbox.repository";

export interface CronLockRedisClient {
  status?: string;
  set: (...args: any[]) => Promise<unknown>;
  eval: (...args: any[]) => Promise<unknown>;
}

export interface CronServiceDependencies {
  lockRedisClient?: CronLockRedisClient | null;
  internalFetch?: typeof fetch;
  enablePubSub?: boolean;
}

const RELEASE_CRON_LOCK_LUA = `
  if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("del", KEYS[1])
  else
    return 0
  end
`;

const isTestEnv =
  process.env.NODE_ENV === "test" ||
  process.env.NODE_TEST_CONTEXT !== undefined ||
  process.argv.some((arg) => arg.includes("test")) ||
  process.env.npm_lifecycle_event === "test";

export class CronService {
  /**
   * Cache cấu hình lịch chạy, mô tả, trạng thái bật/tắt và tham số mặc định của từng cron job.
   * Khởi tạo từ DEFAULT_CRON_SCHEDULES và đồng bộ bền vững với bảng system_configs.
   */
  private readonly jobConfigs: Map<CronJobName, StoredCronJobConfig> = new Map(
    (Object.keys(DEFAULT_CRON_SCHEDULES) as CronJobName[]).map((name) => [
      name,
      {
        cron: DEFAULT_CRON_SCHEDULES[name].cron,
        description: DEFAULT_CRON_SCHEDULES[name].description,
        isEnabled: true,
        defaultParams: { ...DEFAULT_CRON_PARAMS[name] },
      },
    ]),
  );
  private configsLoaded = false;
  private configsLoadPromise?: Promise<void>;
  private readonly lastExecutions = new Map<
    CronJobName,
    CronJobLastExecutionDto
  >();
  private readonly activeJobLocks = new Set<CronJobName>();
  private readonly instanceId = crypto.randomUUID();
  private readonly lockRedisClient?: CronLockRedisClient | null;
  private readonly internalFetch: typeof fetch;
  private redisPublisher?: IORedis;
  private redisSubscriber?: IORedis;
  private isPubSubAvailable = false;

  constructor(
    private readonly repository: CronRepository = cronRepository,
    private readonly r2Service: R2Service = new R2Service(),
    private readonly cronQueueService: CronQueueService = cronQueue,
    private readonly notifier: Pick<
      typeof notificationDispatcher,
      "send"
    > = notificationDispatcher,
    private readonly outboxRepo: Pick<
      OutboxRepository,
      "deletePublishedOlderThan"
    > = outboxRepository,
    deps?: CronServiceDependencies,
  ) {
    this.lockRedisClient = deps?.lockRedisClient;
    this.internalFetch = deps?.internalFetch ?? globalThis.fetch.bind(globalThis);
    const shouldInitPubSub =
      deps?.enablePubSub ?? (!isTestEnv && envConfig.redis.enabled);
    if (shouldInitPubSub) {
      this.initConfigPubSub();
    }
  }

  private initConfigPubSub(): void {
    try {
      const baseOptions = {
        host: envConfig.redis.host,
        port: envConfig.redis.port,
        password: envConfig.redis.password,
        enableReadyCheck: false,
        lazyConnect: true,
        retryStrategy: (times: number) => {
          this.isPubSubAvailable = false;
          return Math.min(times * 500, 10_000);
        },
      };

      this.redisPublisher = new IORedis({
        ...baseOptions,
        maxRetriesPerRequest: 2,
        connectTimeout: 3000,
      });
      this.redisSubscriber = new IORedis({
        ...baseOptions,
        maxRetriesPerRequest: null,
      });

      this.redisSubscriber.on("connect", () => {
        this.isPubSubAvailable = true;
        this.redisSubscriber?.subscribe(CRON_PUBSUB_CHANNEL, (err) => {
          if (err) {
            console.warn(
              "[CronService] Failed to subscribe to cron config invalidation channel:",
              err.message,
            );
          }
        });
      });
      this.redisSubscriber.on("ready", () => {
        this.isPubSubAvailable = true;
      });
      this.redisSubscriber.on("close", () => {
        this.isPubSubAvailable = false;
      });
      this.redisSubscriber.on("end", () => {
        this.isPubSubAvailable = false;
      });
      this.redisSubscriber.on("error", () => {
        this.isPubSubAvailable = false;
      });

      this.redisSubscriber.on("message", (channel, message) => {
        if (channel !== CRON_PUBSUB_CHANNEL) return;
        try {
          const parsed = JSON.parse(message);
          if (parsed?.originInstanceId === this.instanceId) {
            return;
          }
          this.invalidateConfigs();
        } catch {
          this.invalidateConfigs();
        }
      });

      this.redisPublisher.on("ready", () => {
        this.isPubSubAvailable = true;
      });
      this.redisPublisher.on("error", () => {
        this.isPubSubAvailable = false;
      });

      this.redisSubscriber.connect().catch(() => {
        this.isPubSubAvailable = false;
      });
      this.redisPublisher.connect().catch(() => {
        this.isPubSubAvailable = false;
      });
    } catch {
      this.isPubSubAvailable = false;
    }
  }

  invalidateConfigs(): void {
    this.configsLoaded = false;
    this.configsLoadPromise = undefined;
  }

  private publishConfigInvalidation(jobName: CronJobName): void {
    if (!this.isPubSubAvailable || !this.redisPublisher) return;
    this.redisPublisher
      .publish(
        CRON_PUBSUB_CHANNEL,
        JSON.stringify({
          action: "INVALIDATE",
          jobName,
          originInstanceId: this.instanceId,
          timestamp: Date.now(),
        }),
      )
      .catch(() => {});
  }

  async close(): Promise<void> {
    this.invalidateConfigs();
    if (this.redisSubscriber) {
      this.redisSubscriber.disconnect();
      this.redisSubscriber = undefined;
    }
    if (this.redisPublisher) {
      this.redisPublisher.disconnect();
      this.redisPublisher = undefined;
    }
    this.isPubSubAvailable = false;
  }

  private sanitizeDefaultParams(
    jobName: CronJobName,
    rawParams?: CronJobDefaultParamsDto | Record<string, unknown>,
    fallback: CronJobDefaultParamsDto = DEFAULT_CRON_PARAMS[jobName] || {},
  ): CronJobDefaultParamsDto {
    if (jobName === CRON_JOB_NAMES.CLEANUP_AUDIT_LOGS) {
      const rawDays = rawParams?.retentionDays;
      if (rawDays !== undefined) {
        if (
          typeof rawDays !== "number" ||
          !Number.isInteger(rawDays) ||
          rawDays < 30 ||
          rawDays > 3650
        ) {
          throw new AppError(
            "Thời gian lưu trữ Audit Log mặc định phải là số nguyên từ 30 đến 3650 ngày",
            400,
            ERROR_CODE.VALIDATION_ERROR,
          );
        }
        return { retentionDays: rawDays };
      }
      return {
        retentionDays:
          fallback.retentionDays ?? DEFAULT_AUDIT_LOG_RETENTION_DAYS,
      };
    }

    if (jobName === CRON_JOB_NAMES.CLEANUP_UNCONFIRMED_UPLOADS) {
      const rawHours = rawParams?.maxAgeHours;
      if (rawHours !== undefined) {
        if (
          typeof rawHours !== "number" ||
          !Number.isInteger(rawHours) ||
          rawHours < 1 ||
          rawHours > 720
        ) {
          throw new AppError(
            "Thời gian tối đa dọn dẹp upload phải là số nguyên từ 1 đến 720 giờ",
            400,
            ERROR_CODE.VALIDATION_ERROR,
          );
        }
        return { maxAgeHours: rawHours };
      }
      return {
        maxAgeHours:
          fallback.maxAgeHours ?? DEFAULT_UNCONFIRMED_UPLOAD_MAX_AGE_HOURS,
      };
    }

    if (jobName === CRON_JOB_NAMES.CLEANUP_MEDIA_ORPHAN_FILES) {
      const next: CronJobDefaultParamsDto = {
        maxAgeHours:
          fallback.maxAgeHours ?? DEFAULT_UNCONFIRMED_UPLOAD_MAX_AGE_HOURS,
        retentionDays:
          fallback.retentionDays ?? DEFAULT_AUDIT_LOG_RETENTION_DAYS,
      };
      if (rawParams?.maxAgeHours !== undefined) {
        if (
          typeof rawParams.maxAgeHours !== "number" ||
          !Number.isInteger(rawParams.maxAgeHours) ||
          rawParams.maxAgeHours < 1 ||
          rawParams.maxAgeHours > 720
        ) {
          throw new AppError(
            "Thời gian tối đa dọn dẹp tệp chưa xác nhận phải là số nguyên từ 1 đến 720 giờ",
            400,
            ERROR_CODE.VALIDATION_ERROR,
          );
        }
        next.maxAgeHours = rawParams.maxAgeHours;
      }
      if (rawParams?.retentionDays !== undefined) {
        if (
          typeof rawParams.retentionDays !== "number" ||
          !Number.isInteger(rawParams.retentionDays) ||
          rawParams.retentionDays < 30 ||
          rawParams.retentionDays > 3650
        ) {
          throw new AppError(
            "Thời gian lưu giữ tệp đã xóa mềm phải là số nguyên từ 30 đến 3650 ngày",
            400,
            ERROR_CODE.VALIDATION_ERROR,
          );
        }
        next.retentionDays = rawParams.retentionDays;
      }
      return next;
    }

    return {};
  }

  private async ensureConfigsLoaded(
    options: { throwOnError?: boolean } = {},
  ): Promise<void> {
    if (this.configsLoaded) return;
    if (this.configsLoadPromise) {
      return this.configsLoadPromise;
    }

    if (typeof (this.repository as any).findAllJobConfigs !== "function") {
      this.configsLoaded = true;
      return;
    }

    let loadPromise!: Promise<void>;
    loadPromise = (async () => {
      try {
        const storedMap = await (this.repository as any).findAllJobConfigs();
        if (storedMap && typeof storedMap === "object") {
          for (const jobName of Object.keys(
            DEFAULT_CRON_SCHEDULES,
          ) as CronJobName[]) {
            const stored = storedMap[jobName];
            if (!stored || typeof stored !== "object") continue;

            const current = this.jobConfigs.get(jobName)!;
            const mergedParams =
              stored.defaultParams && typeof stored.defaultParams === "object"
                ? { ...current.defaultParams, ...stored.defaultParams }
                : current.defaultParams;

            this.jobConfigs.set(jobName, {
              cron:
                typeof stored.cron === "string" && stored.cron.trim()
                  ? stored.cron.trim()
                  : current.cron,
              description:
                typeof stored.description === "string" &&
                stored.description.trim()
                  ? stored.description.trim()
                  : current.description,
              isEnabled:
                typeof stored.isEnabled === "boolean"
                  ? stored.isEnabled
                  : current.isEnabled,
              defaultParams: mergedParams,
            });
          }
        }
        this.configsLoaded = true;
      } catch (err: any) {
        this.configsLoaded = false;
        console.warn(
          "[CronService] Failed to load cron job configs from DB:",
          err?.message || err,
        );
        if (options.throwOnError) {
          throw err;
        }
      } finally {
        if (this.configsLoadPromise === loadPromise) {
          this.configsLoadPromise = undefined;
        }
      }
    })();

    this.configsLoadPromise = loadPromise;
    return loadPromise;
  }

  private recordExecution(jobName: CronJobName, status: CronJobStatus): void {
    this.lastExecutions.set(jobName, {
      lastRunAt: new Date().toISOString(),
      lastStatus: status,
    });
  }

  private async getLatestExecutionsMap(): Promise<
    Partial<Record<CronJobName, CronJobLastExecutionDto>>
  > {
    const merged: Partial<Record<CronJobName, CronJobLastExecutionDto>> = {};
    if (
      typeof (this.repository as any).findLatestJobExecutions === "function"
    ) {
      try {
        const persisted = await (
          this.repository as any
        ).findLatestJobExecutions();
        if (persisted && typeof persisted === "object") {
          Object.assign(merged, persisted);
        }
      } catch (err: any) {
        console.warn(
          "[CronService] Failed to load latest job executions:",
          err?.message || err,
        );
      }
    }

    for (const [jobName, memExec] of this.lastExecutions.entries()) {
      const existing = merged[jobName];
      if (
        !existing ||
        Date.parse(memExec.lastRunAt) >= Date.parse(existing.lastRunAt)
      ) {
        merged[jobName] = memExec;
      }
    }

    return merged;
  }

  private toJobItemDto(
    jobName: CronJobName,
    config: StoredCronJobConfig,
    execution?: CronJobLastExecutionDto | null,
  ): CronJobItemDto {
    const schedule: CronScheduleConfig = parseScheduleFromCron(config.cron);
    return {
      name: jobName,
      cron: config.cron,
      schedule,
      scheduleLabel: formatCronScheduleLabel(schedule),
      description: config.description,
      isEnabled: config.isEnabled,
      defaultParams: { ...config.defaultParams },
      ...(execution ? { lastRun: execution.lastRunAt } : {}),
      lastRunAt: execution?.lastRunAt ?? null,
      lastStatus: execution?.lastStatus ?? CRON_JOB_STATUS.READY,
    };
  }

  /**
   * Nạp toàn bộ cấu hình cron job từ CSDL và đồng bộ vào BullMQ khi server khởi động
   */
  async syncSchedulers(): Promise<void> {
    await this.ensureConfigsLoaded({ throwOnError: true });
    const scheduleMap: Partial<
      Record<
        CronJobName,
        { cron: string; isEnabled: boolean; params: Record<string, unknown> }
      >
    > = {};

    for (const [jobName, cfg] of this.jobConfigs.entries()) {
      scheduleMap[jobName] = {
        cron: cfg.cron,
        isEnabled: cfg.isEnabled,
        params: { ...cfg.defaultParams },
      };
    }

    await this.cronQueueService.registerSchedules(scheduleMap);
  }

  /**
   * Danh sách toàn bộ các tác vụ định kỳ đã đăng ký trong hệ thống
   */
  async listJobs(search?: string): Promise<CronJobItemDto[]> {
    await this.ensureConfigsLoaded();
    const latestExecutions = await this.getLatestExecutionsMap();

    const jobs: CronJobItemDto[] = (
      Object.keys(DEFAULT_CRON_SCHEDULES) as CronJobName[]
    ).map((name) =>
      this.toJobItemDto(
        name,
        this.jobConfigs.get(name)!,
        latestExecutions[name] ?? null,
      ),
    );

    if (search) {
      const lower = search.toLowerCase();
      return jobs.filter(
        (j) =>
          j.name.toLowerCase().includes(lower) ||
          j.description.toLowerCase().includes(lower) ||
          j.scheduleLabel.toLowerCase().includes(lower),
      );
    }

    return jobs;
  }

  /**
   * Cập nhật lịch chạy trực quan, mô tả, trạng thái hoặc tham số mặc định của Cron Job
   */
  async updateJob(
    jobName: CronJobName,
    dto: UpdateCronJobDto,
    actorContext?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ): Promise<CronJobItemDto> {
    if (!DEFAULT_CRON_SCHEDULES[jobName]) {
      throw new AppError(
        `Job name '${jobName}' không được hỗ trợ`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    await this.ensureConfigsLoaded({ throwOnError: true });
    const prev = this.jobConfigs.get(jobName)!;

    const nextCron = dto.schedule
      ? buildCronFromSchedule(dto.schedule)
      : prev.cron;
    const nextDescription =
      dto.description !== undefined && dto.description.trim().length > 0
        ? dto.description.trim()
        : prev.description;
    const nextIsEnabled =
      dto.isEnabled !== undefined ? dto.isEnabled : prev.isEnabled;
    const nextDefaultParams =
      dto.defaultParams !== undefined
        ? this.sanitizeDefaultParams(jobName, dto.defaultParams, prev.defaultParams)
        : { ...prev.defaultParams };

    const nextConfig: StoredCronJobConfig = {
      cron: nextCron,
      description: nextDescription,
      isEnabled: nextIsEnabled,
      defaultParams: nextDefaultParams,
    };

    if (typeof (this.repository as any).upsertJobConfig === "function") {
      await (this.repository as any).upsertJobConfig(jobName, nextConfig);
    }
    this.jobConfigs.set(jobName, nextConfig);

    if (nextConfig.isEnabled) {
      await this.cronQueueService.enableJobScheduler(jobName, {
        cron: nextConfig.cron,
        params: { ...nextConfig.defaultParams },
      });
    } else {
      await this.cronQueueService.disableJobScheduler(jobName);
    }

    this.publishConfigInvalidation(jobName);

    await this.repository.createAuditLog({
      actorId: actorContext?.actorId,
      action: AUDIT_ACTION.UPDATE_CRON_JOB,
      targetType: AUDIT_TARGET_TYPE.CRON_JOB,
      targetId: jobName,
      details: {
        previous: prev,
        updated: nextConfig,
        scheduleInput: dto.schedule ?? null,
      },
      ipAddress: actorContext?.ipAddress,
      userAgent: actorContext?.userAgent,
    });

    const latestExecutions = await this.getLatestExecutionsMap();
    return this.toJobItemDto(
      jobName,
      nextConfig,
      latestExecutions[jobName] ?? null,
    );
  }

  /**
   * Toggle trạng thái enable/disable của một cron job.
   * Lưu bền vững và đồng bộ với BullMQ scheduler.
   */
  async toggleJob(
    jobName: CronJobName,
    actorContext?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ): Promise<ToggleCronJobResultDto> {
    await this.ensureConfigsLoaded({ throwOnError: true });
    const current = this.jobConfigs.get(jobName) || {
      cron: DEFAULT_CRON_SCHEDULES[jobName].cron,
      description: DEFAULT_CRON_SCHEDULES[jobName].description,
      isEnabled: true,
      defaultParams: { ...DEFAULT_CRON_PARAMS[jobName] },
    };
    const newState = !current.isEnabled;
    const nextConfig: StoredCronJobConfig = {
      ...current,
      isEnabled: newState,
    };

    if (typeof (this.repository as any).upsertJobConfig === "function") {
      await (this.repository as any).upsertJobConfig(jobName, nextConfig);
    }
    this.jobConfigs.set(jobName, nextConfig);

    if (newState) {
      await this.cronQueueService.enableJobScheduler(jobName, {
        cron: nextConfig.cron,
        params: { ...nextConfig.defaultParams },
      });
    } else {
      await this.cronQueueService.disableJobScheduler(jobName);
    }

    this.publishConfigInvalidation(jobName);

    await this.repository.createAuditLog({
      actorId: actorContext?.actorId,
      action: AUDIT_ACTION.TOGGLE_CRON_JOB,
      targetType: AUDIT_TARGET_TYPE.CRON_JOB,
      targetId: jobName,
      details: { isEnabled: newState },
      ipAddress: actorContext?.ipAddress,
      userAgent: actorContext?.userAgent,
    });

    return { jobName, isEnabled: newState };
  }

  /**
   * 1. Dọn dẹp các bản ghi Audit Logs cũ hơn số ngày quy định (mặc định 30 ngày)
   */
  async executeAuditLogCleanup(
    retentionDays = DEFAULT_AUDIT_LOG_RETENTION_DAYS,
    options?: { skipAuditLog?: boolean },
  ): Promise<{
    deletedCount: number;
    retentionDays: number;
    cutoffDate: string;
  }> {
    // SEC-18: Kiểm tra cận dưới tối thiểu 30 ngày (Defense-in-depth)
    if (!Number.isFinite(retentionDays) || retentionDays < 30) {
      throw new AppError(
        "Thời gian lưu trữ Audit Log tối thiểu phải từ 30 ngày để đảm bảo an toàn bằng chứng kiểm toán",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const cutoffDate = new Date(
      Date.now() - retentionDays * 24 * 60 * 60 * 1000,
    );
    const deletedCount =
      await this.repository.deleteAuditLogsOlderThan(cutoffDate);

    if (!options?.skipAuditLog) {
      this.recordExecution(
        CRON_JOB_NAMES.CLEANUP_AUDIT_LOGS,
        CRON_JOB_STATUS.SUCCESS,
      );
      await this.repository.createAuditLog({
        action: AUDIT_ACTION.CLEANUP_AUDIT_LOGS,
        targetType: AUDIT_TARGET_TYPE.CRON_JOB,
        targetId: CRON_JOB_NAMES.CLEANUP_AUDIT_LOGS,
        details: {
          status: CRON_JOB_STATUS.SUCCESS,
          deletedCount,
          retentionDays,
          cutoffDate: cutoffDate.toISOString(),
        },
      });
    }

    return {
      deletedCount,
      retentionDays,
      cutoffDate: cutoffDate.toISOString(),
    };
  }

  /**
   * 2. Quét và dọn dẹp các file tải lên không xác nhận / rác trên Cloudflare R2 / S3
   */
  async executeUploadsCleanup(
    maxAgeHours = DEFAULT_UNCONFIRMED_UPLOAD_MAX_AGE_HOURS,
    options?: { skipAuditLog?: boolean },
  ): Promise<{
    scannedCount: number;
    deletedCount: number;
    failedCount: number;
    deletedKeys: string[];
    failedKeys: string[];
  }> {
    const now = Date.now();
    const maxAgeMs = maxAgeHours * 60 * 60 * 1000;

    // Lấy toàn bộ danh sách file trong thư mục avatars/
    const objects = await this.r2Service.listObjects("avatars/");
    if (objects.length === 0) {
      if (!options?.skipAuditLog) {
        this.recordExecution(
          CRON_JOB_NAMES.CLEANUP_UNCONFIRMED_UPLOADS,
          CRON_JOB_STATUS.SUCCESS,
        );
      }
      return {
        scannedCount: 0,
        deletedCount: 0,
        failedCount: 0,
        deletedKeys: [],
        failedKeys: [],
      };
    }

    // Lấy toàn bộ các avatarUrl đang được User trong cơ sở dữ liệu liên kết
    const activeUrls = await this.repository.getAllUserAvatarUrls();
    const activeKeySet = new Set<string>();

    for (const url of activeUrls) {
      let pathname = url;
      try {
        pathname = new URL(url).pathname;
      } catch {
        pathname = url.split(/[?#]/)[0] || "";
      }
      // url có dạng https://.../avatars/user-id/xyz.webp?X-Amz-... -> lấy 'avatars/user-id/xyz.webp'
      const match = pathname.match(/avatars\/.+$/);
      if (match) {
        activeKeySet.add(match[0]);
      }
    }

    const candidateKeys: string[] = [];

    for (const obj of objects) {
      // Nếu file chưa từng được liên kết với bất kỳ User nào và đã tồn tại quá maxAgeHours
      const isOrphaned = !activeKeySet.has(obj.key);
      const isOldEnough = obj.lastModified
        ? now - obj.lastModified.getTime() > maxAgeMs
        : false;

      if (isOrphaned && isOldEnough) {
        candidateKeys.push(obj.key);
      }
    }

    let deletedKeys: string[] = [];
    let failedKeys: string[] = [];

    if (candidateKeys.length > 0) {
      if (typeof this.r2Service.deleteFiles === "function") {
        try {
          const batchResult = await (this.r2Service.deleteFiles as any)(
            candidateKeys,
          );
          if (
            batchResult &&
            Array.isArray(batchResult.deletedKeys) &&
            Array.isArray(batchResult.failedKeys)
          ) {
            deletedKeys = batchResult.deletedKeys;
            failedKeys = batchResult.failedKeys;
          } else {
            deletedKeys = [...candidateKeys];
          }
        } catch (err: any) {
          console.warn(
            `[CronService] Failed to batch delete orphaned files:`,
            err?.message || err,
          );
          deletedKeys = [];
          failedKeys = [...candidateKeys];
        }
      } else {
        for (const key of candidateKeys) {
          try {
            await this.r2Service.deleteFile(key);
            deletedKeys.push(key);
          } catch (err: any) {
            console.warn(
              `[CronService] Failed to delete orphaned file '${key}':`,
              err?.message || err,
            );
            failedKeys.push(key);
          }
        }
      }
    }

    if (!options?.skipAuditLog) {
      const status =
        failedKeys.length > 0 && deletedKeys.length === 0
          ? CRON_JOB_STATUS.FAILED
          : CRON_JOB_STATUS.SUCCESS;
      this.recordExecution(CRON_JOB_NAMES.CLEANUP_UNCONFIRMED_UPLOADS, status);
      if (deletedKeys.length > 0 || failedKeys.length > 0) {
        await this.repository.createAuditLog({
          action: AUDIT_ACTION.CLEANUP_UNCONFIRMED_UPLOADS,
          targetType: AUDIT_TARGET_TYPE.CRON_JOB,
          targetId: CRON_JOB_NAMES.CLEANUP_UNCONFIRMED_UPLOADS,
          details: {
            status,
            scannedCount: objects.length,
            deletedCount: deletedKeys.length,
            failedCount: failedKeys.length,
            maxAgeHours,
          },
        });
      }
    }

    return {
      scannedCount: objects.length,
      deletedCount: deletedKeys.length,
      failedCount: failedKeys.length,
      deletedKeys,
      failedKeys,
    };
  }

  /**
   * 3. Dọn dẹp định kỳ các Token xác thực và phiên đã hết hạn
   */
  async executeExpiredTokensCleanup(options?: {
    skipAuditLog?: boolean;
  }): Promise<{
    refreshTokensCount: number;
    verificationTokensCount: number;
    passwordResetTokensCount: number;
    totalDeleted: number;
  }> {
    const now = new Date();
    const result = await this.repository.deleteExpiredTokens(now);

    // Dọn dẹp các Outbox Events đã hoàn tất (PUBLISHED) cũ hơn 14 ngày
    // để bảo toàn đủ dữ liệu 7 ngày cho weekly-summary-digest
    const outboxCutoff = new Date(
      Date.now() -
        DEFAULT_PUBLISHED_OUTBOX_RETENTION_DAYS * 24 * 60 * 60 * 1000,
    );
    const outboxDeleted = await this.outboxRepo
      .deletePublishedOlderThan(outboxCutoff)
      .catch((err: any) => {
        console.warn(
          "[CronService] Failed to clean up old published outbox events:",
          err?.message || err,
        );
        return 0;
      });

    const totalDeleted =
      result.refreshTokensCount +
      result.verificationTokensCount +
      result.passwordResetTokensCount +
      outboxDeleted;

    if (!options?.skipAuditLog) {
      this.recordExecution(
        CRON_JOB_NAMES.CLEANUP_EXPIRED_TOKENS,
        CRON_JOB_STATUS.SUCCESS,
      );
      if (totalDeleted > 0) {
        await this.repository.createAuditLog({
          action: AUDIT_ACTION.CLEANUP_EXPIRED_TOKENS,
          targetType: AUDIT_TARGET_TYPE.CRON_JOB,
          targetId: CRON_JOB_NAMES.CLEANUP_EXPIRED_TOKENS,
          details: {
            status: CRON_JOB_STATUS.SUCCESS,
            ...result,
            outboxDeleted,
            totalDeleted,
          },
        });
      }
    }

    return {
      ...result,
      totalDeleted,
    };
  }

  private buildInternalHeaders(includeJsonContentType = false): Record<string, string> {
    const headers: Record<string, string> = {};
    if (includeJsonContentType) {
      headers["Content-Type"] = "application/json";
    }
    if (envConfig.internalService.token.trim()) {
      headers[GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN] =
        envConfig.internalService.token.trim();
    }
    if (envConfig.gateway.internalSecret.trim()) {
      headers[GATEWAY_HEADERS.INTERNAL_SECRET] =
        envConfig.gateway.internalSecret.trim();
    }
    return headers;
  }

  private async fetchReportingSummaryStats(
    startDate: string,
    endDate: string,
  ): Promise<Partial<ActivitySummaryStatsDto>> {
    const internalToken = envConfig.internalService.token.trim();
    if (!internalToken) {
      return {};
    }

    const baseUrl = envConfig.reporting.serviceUrl.replace(/\/+$/, "");
    const query = new URLSearchParams({ startDate, endDate });
    try {
      const response = await this.internalFetch(
        `${baseUrl}/api/v1/statistics/internal/summary?${query.toString()}`,
        {
          method: "GET",
          headers: this.buildInternalHeaders(false),
          signal: AbortSignal.timeout(5000),
        },
      );
      if (!response.ok) {
        console.warn(
          `[CronService] Failed to fetch PPE summary from reporting-service: HTTP ${response.status}`,
        );
        return {};
      }
      const body = (await response.json().catch(() => null)) as {
        data?: Record<string, unknown>;
      } | null;
      const data = body?.data;
      if (!data || typeof data !== "object") {
        return {};
      }
      const ppeStats: Partial<ActivitySummaryStatsDto> = {};
      if (typeof data.totalIncidents === "number") {
        ppeStats.totalIncidents = data.totalIncidents;
      }
      if (typeof data.openIncidents === "number") {
        ppeStats.openIncidents = data.openIncidents;
      }
      if (typeof data.resolvedIncidents === "number") {
        ppeStats.resolvedIncidents = data.resolvedIncidents;
      }
      if (typeof data.trueViolations === "number") {
        ppeStats.trueViolations = data.trueViolations;
      }
      if (typeof data.falseAlarms === "number") {
        ppeStats.falseAlarms = data.falseAlarms;
      }
      if (typeof data.complianceRate === "number") {
        ppeStats.complianceRate = data.complianceRate;
      }
      return ppeStats;
    } catch (err: any) {
      console.warn(
        "[CronService] Error calling reporting-service internal summary:",
        err?.message || err,
      );
      return {};
    }
  }

  private async acquireExecutionLock(jobName: CronJobName): Promise<{
    jobName: CronJobName;
    token: string;
    lockKey: string;
    redis: CronLockRedisClient | null;
  }> {
    if (this.activeJobLocks.has(jobName)) {
      throw new AppError(
        `Tác vụ '${jobName}' đang được thực thi, vui lòng đợi lượt hiện tại hoàn tất`,
        409,
        ERROR_CODE.IDEMPOTENCY_CONFLICT,
      );
    }

    this.activeJobLocks.add(jobName);
    const token = crypto.randomUUID();
    const lockKey = `${CRON_LOCK_KEY_PREFIX}${jobName}`;
    const candidateRedis =
      this.lockRedisClient !== undefined
        ? this.lockRedisClient
        : (getSharedRateLimitRedisClient() as CronLockRedisClient | null);

    let activeRedis: CronLockRedisClient | null = null;
    if (
      candidateRedis &&
      (candidateRedis.status === undefined || candidateRedis.status === "ready")
    ) {
      try {
        const acquired = await candidateRedis.set(
          lockKey,
          token,
          "PX",
          CRON_LOCK_TTL_MS,
          "NX",
        );
        if (acquired !== "OK" && acquired !== true) {
          this.activeJobLocks.delete(jobName);
          throw new AppError(
            `Tác vụ '${jobName}' đang được thực thi bởi một tiến trình khác`,
            409,
            ERROR_CODE.IDEMPOTENCY_CONFLICT,
          );
        }
        activeRedis = candidateRedis;
      } catch (err: any) {
        if (
          err instanceof AppError &&
          err.code === ERROR_CODE.IDEMPOTENCY_CONFLICT
        ) {
          throw err;
        }
        console.warn(
          `[CronService] Redis lock check unavailable for '${jobName}', falling back to local mutex:`,
          err?.message || err,
        );
      }
    }

    return { jobName, token, lockKey, redis: activeRedis };
  }

  private async releaseExecutionLock(lock: {
    jobName: CronJobName;
    token: string;
    lockKey: string;
    redis: CronLockRedisClient | null;
  }): Promise<void> {
    this.activeJobLocks.delete(lock.jobName);
    if (lock.redis) {
      await lock.redis
        .eval(RELEASE_CRON_LOCK_LUA, 1, lock.lockKey, lock.token)
        .catch(() => {});
    }
  }

  async executeDailyReportingRollup(
    params: { siteId?: string; statDate?: string } = {},
    options?: { skipAuditLog?: boolean },
  ): Promise<Record<string, unknown>> {
    const internalToken = envConfig.internalService.token.trim();
    if (!internalToken) {
      throw new AppError(
        "INTERNAL_SERVICE_TOKEN chưa được cấu hình để gọi reporting-service",
        503,
        ERROR_CODE.SERVICE_UNAVAILABLE,
      );
    }

    const baseUrl = envConfig.reporting.serviceUrl.replace(/\/+$/, "");
    const payload: Record<string, string> = {};
    if (typeof params.siteId === "string" && params.siteId.trim()) {
      payload.siteId = params.siteId.trim();
    }
    if (typeof params.statDate === "string" && params.statDate.trim()) {
      payload.statDate = params.statDate.trim();
    }

    const response = await this.internalFetch(
      `${baseUrl}/api/v1/statistics/internal/aggregate-daily`,
      {
        method: "POST",
        headers: this.buildInternalHeaders(true),
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(15_000),
      },
    );

    const parsed = (await response.json().catch(() => null)) as {
      data?: Record<string, unknown>;
      message?: string;
    } | null;

    if (!response.ok) {
      throw new AppError(
        parsed?.message ||
          `reporting-service aggregate-daily trả về mã lỗi ${response.status}`,
        502,
        ERROR_CODE.BAD_GATEWAY,
      );
    }

    const resultData = parsed?.data || { ok: true };
    if (!options?.skipAuditLog) {
      this.recordExecution(
        CRON_JOB_NAMES.AGGREGATE_DAILY_STATISTICS,
        CRON_JOB_STATUS.SUCCESS,
      );
      await this.repository.createAuditLog({
        action: AUDIT_ACTION.AGGREGATE_DAILY_STATISTICS,
        targetType: AUDIT_TARGET_TYPE.CRON_JOB,
        targetId: CRON_JOB_NAMES.AGGREGATE_DAILY_STATISTICS,
        details: {
          status: CRON_JOB_STATUS.SUCCESS,
          ...resultData,
        },
      });
    }

    return resultData;
  }

  async executeMediaOrphanCleanup(
    params: {
      unconfirmedMaxAgeHours?: number;
      maxAgeHours?: number;
      softDeletedRetentionDays?: number;
      retentionDays?: number;
    } = {},
    options?: { skipAuditLog?: boolean },
  ): Promise<Record<string, unknown>> {
    const internalToken = envConfig.internalService.token.trim();
    if (!internalToken) {
      throw new AppError(
        "INTERNAL_SERVICE_TOKEN chưa được cấu hình để gọi media-service",
        503,
        ERROR_CODE.SERVICE_UNAVAILABLE,
      );
    }

    const unconfirmedMaxAgeHours =
      typeof params.unconfirmedMaxAgeHours === "number"
        ? params.unconfirmedMaxAgeHours
        : typeof params.maxAgeHours === "number"
          ? params.maxAgeHours
          : DEFAULT_UNCONFIRMED_UPLOAD_MAX_AGE_HOURS;
    const softDeletedRetentionDays =
      typeof params.softDeletedRetentionDays === "number"
        ? params.softDeletedRetentionDays
        : typeof params.retentionDays === "number"
          ? params.retentionDays
          : DEFAULT_AUDIT_LOG_RETENTION_DAYS;

    if (
      !Number.isFinite(softDeletedRetentionDays) ||
      softDeletedRetentionDays < 30
    ) {
      throw new AppError(
        "Thời gian lưu giữ tệp đã xóa mềm tối thiểu phải từ 30 ngày để bảo vệ bằng chứng kiểm toán",
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    const baseUrl = envConfig.media.serviceUrl.replace(/\/+$/, "");
    const response = await this.internalFetch(
      `${baseUrl}/api/v1/files/internal/cleanup`,
      {
        method: "POST",
        headers: this.buildInternalHeaders(true),
        body: JSON.stringify({
          unconfirmedMaxAgeHours,
          softDeletedRetentionDays,
        }),
        signal: AbortSignal.timeout(15_000),
      },
    );

    const parsed = (await response.json().catch(() => null)) as {
      data?: Record<string, unknown>;
      message?: string;
    } | null;

    if (!response.ok) {
      throw new AppError(
        parsed?.message ||
          `media-service cleanup trả về mã lỗi ${response.status}`,
        502,
        ERROR_CODE.BAD_GATEWAY,
      );
    }

    const resultData = parsed?.data || { ok: true };
    if (!options?.skipAuditLog) {
      this.recordExecution(
        CRON_JOB_NAMES.CLEANUP_MEDIA_ORPHAN_FILES,
        CRON_JOB_STATUS.SUCCESS,
      );
      await this.repository.createAuditLog({
        action: AUDIT_ACTION.CLEANUP_ORPHAN_FILES,
        targetType: AUDIT_TARGET_TYPE.CRON_JOB,
        targetId: CRON_JOB_NAMES.CLEANUP_MEDIA_ORPHAN_FILES,
        details: {
          status: CRON_JOB_STATUS.SUCCESS,
          ...resultData,
        },
      });
    }

    return resultData;
  }

  /**
   * 4. Tổng hợp hoạt động định kỳ (Hàng ngày / Hàng tuần) và gửi email báo cáo tới Quản trị viên
   */
  async executeSummaryDigest(options: {
    period: "DAILY" | "WEEKLY";
    skipAuditLog?: boolean;
  }): Promise<{
    status: CronJobStatus;
    period: "DAILY" | "WEEKLY";
    startDate: string;
    endDate: string;
    stats: any;
    recipientCount: number;
    failedCount: number;
    skippedCount: number;
  }> {
    const durationDays = options.period === "WEEKLY" ? 7 : 1;
    const prevDate = new Date(Date.now() - durationDays * 24 * 60 * 60 * 1000);
    const yesterdayDate = new Date(Date.now() - 24 * 60 * 60 * 1000);
    const startDateStr = formatVietnamDate(prevDate);
    const endDateStr = formatVietnamDate(yesterdayDate);
    const startIso = formatVietnamDate(prevDate, "YYYY-MM-DD");
    const endIso = formatVietnamDate(yesterdayDate, "YYYY-MM-DD");

    const { startOfDay: startDate } = getVietnamDayRange(startDateStr);
    const { endOfDay: endDate } = getVietnamDayRange(endDateStr);

    const [localStats, reportingStats, admins] = await Promise.all([
      this.repository.getActivityStats(startDate, endDate),
      this.fetchReportingSummaryStats(startIso, endIso),
      this.repository.findAdminUsers(),
    ]);
    const stats = {
      ...localStats,
      ...reportingStats,
    };

    const periodText = options.period === "WEEKLY" ? "Hàng tuần" : "Hàng ngày";
    let sentCount = 0;
    let failedCount = 0;
    let skippedCount = 0;

    for (const admin of admins) {
      const email = typeof admin.email === "string" ? admin.email.trim() : "";
      if (!email) {
        skippedCount += 1;
        continue;
      }

      try {
        const dispatched = await (this.notifier.send as any)({
          userId: admin.id,
          channels: [NOTIFICATION_CHANNEL.EMAIL],
          email: {
            toEmail: email,
            templateKey: EMAIL_TEMPLATE_KEY.ACTIVITY_SUMMARY_DIGEST,
            templateData: {
              period: periodText,
              startDate: startDateStr,
              endDate: endDateStr,
              ...stats,
            },
          },
        });
        if (dispatched === false) {
          skippedCount += 1;
        } else {
          sentCount += 1;
        }
      } catch (err: any) {
        failedCount += 1;
        console.warn(
          `[CronService] Failed to send digest email to ${email}:`,
          err?.message || err,
        );
      }
    }

    const digestJobName =
      options.period === "WEEKLY"
        ? CRON_JOB_NAMES.WEEKLY_SUMMARY_DIGEST
        : CRON_JOB_NAMES.DAILY_SUMMARY_DIGEST;
    const digestStatus =
      admins.length > 0 && sentCount === 0 && failedCount > 0
        ? CRON_JOB_STATUS.FAILED
        : CRON_JOB_STATUS.SUCCESS;

    if (!options.skipAuditLog) {
      this.recordExecution(digestJobName, digestStatus);
      await this.repository.createAuditLog({
        action: AUDIT_ACTION.SEND_SUMMARY_DIGEST,
        targetType: AUDIT_TARGET_TYPE.CRON_JOB,
        targetId: digestJobName,
        details: {
          status: digestStatus,
          period: options.period,
          stats,
          recipientCount: sentCount,
          failedCount,
          skippedCount,
        },
      });
    }

    return {
      status: digestStatus,
      period: options.period,
      startDate: startDate.toISOString(),
      endDate: endDate.toISOString(),
      stats,
      recipientCount: sentCount,
      failedCount,
      skippedCount,
    };
  }

  /**
   * Kích hoạt chạy ngay một Cron Job bất kỳ (Manual trigger từ Admin hoặc Scheduled từ BullMQ Worker)
   */
  async triggerJob(
    jobName: CronJobName,
    params: Record<string, unknown> = {},
    actorContext?: { actorId?: string; ipAddress?: string; userAgent?: string },
  ): Promise<CronJobExecutionResultDto> {
    if (!DEFAULT_CRON_SCHEDULES[jobName]) {
      throw new AppError(
        `Job name '${jobName}' không được hỗ trợ`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }

    await this.ensureConfigsLoaded({ throwOnError: true });
    const configuredDefaults =
      this.jobConfigs.get(jobName)?.defaultParams || {};
    const effectiveParams: Record<string, unknown> = {
      ...configuredDefaults,
      ...params,
    };
    const triggerSource = actorContext?.actorId
      ? CRON_TRIGGER_SOURCE.MANUAL
      : CRON_TRIGGER_SOURCE.SCHEDULED;

    const lock = await this.acquireExecutionLock(jobName);
    const startTime = Date.now();
    let executionData: Record<string, unknown> | undefined;

    try {
      switch (jobName) {
        case CRON_JOB_NAMES.CLEANUP_AUDIT_LOGS: {
          const days =
            typeof effectiveParams["retentionDays"] === "number"
              ? effectiveParams["retentionDays"]
              : DEFAULT_AUDIT_LOG_RETENTION_DAYS;
          executionData = await this.executeAuditLogCleanup(days, {
            skipAuditLog: true,
          });
          break;
        }
        case CRON_JOB_NAMES.CLEANUP_UNCONFIRMED_UPLOADS: {
          const hours =
            typeof effectiveParams["maxAgeHours"] === "number"
              ? effectiveParams["maxAgeHours"]
              : DEFAULT_UNCONFIRMED_UPLOAD_MAX_AGE_HOURS;
          const uploadsRes = await this.executeUploadsCleanup(hours, {
            skipAuditLog: true,
          });
          executionData = uploadsRes;
          if (uploadsRes.failedCount > 0 && uploadsRes.deletedCount === 0) {
            throw new AppError(
              `Dọn dẹp tệp upload rác thất bại hoàn toàn (${uploadsRes.failedCount} tệp lỗi)`,
              502,
              ERROR_CODE.BAD_GATEWAY,
            );
          }
          break;
        }
        case CRON_JOB_NAMES.CLEANUP_EXPIRED_TOKENS: {
          executionData = await this.executeExpiredTokensCleanup({
            skipAuditLog: true,
          });
          break;
        }
        case CRON_JOB_NAMES.DAILY_SUMMARY_DIGEST: {
          const digestRes = await this.executeSummaryDigest({
            period: "DAILY",
            skipAuditLog: true,
          });
          executionData = digestRes;
          if (digestRes.status === CRON_JOB_STATUS.FAILED) {
            throw new AppError(
              `Gửi báo cáo tổng hợp hàng ngày thất bại (${digestRes.failedCount} lỗi)`,
              502,
              ERROR_CODE.BAD_GATEWAY,
            );
          }
          break;
        }
        case CRON_JOB_NAMES.WEEKLY_SUMMARY_DIGEST: {
          const digestRes = await this.executeSummaryDigest({
            period: "WEEKLY",
            skipAuditLog: true,
          });
          executionData = digestRes;
          if (digestRes.status === CRON_JOB_STATUS.FAILED) {
            throw new AppError(
              `Gửi báo cáo tổng hợp hàng tuần thất bại (${digestRes.failedCount} lỗi)`,
              502,
              ERROR_CODE.BAD_GATEWAY,
            );
          }
          break;
        }
        case CRON_JOB_NAMES.AGGREGATE_DAILY_STATISTICS: {
          executionData = await this.executeDailyReportingRollup(
            {
              siteId:
                typeof effectiveParams["siteId"] === "string"
                  ? effectiveParams["siteId"]
                  : undefined,
              statDate:
                typeof effectiveParams["statDate"] === "string"
                  ? effectiveParams["statDate"]
                  : undefined,
            },
            { skipAuditLog: true },
          );
          break;
        }
        case CRON_JOB_NAMES.CLEANUP_MEDIA_ORPHAN_FILES: {
          executionData = await this.executeMediaOrphanCleanup(
            {
              unconfirmedMaxAgeHours:
                typeof effectiveParams["unconfirmedMaxAgeHours"] === "number"
                  ? effectiveParams["unconfirmedMaxAgeHours"]
                  : undefined,
              maxAgeHours:
                typeof effectiveParams["maxAgeHours"] === "number"
                  ? effectiveParams["maxAgeHours"]
                  : undefined,
              softDeletedRetentionDays:
                typeof effectiveParams["softDeletedRetentionDays"] === "number"
                  ? effectiveParams["softDeletedRetentionDays"]
                  : undefined,
              retentionDays:
                typeof effectiveParams["retentionDays"] === "number"
                  ? effectiveParams["retentionDays"]
                  : undefined,
            },
            { skipAuditLog: true },
          );
          break;
        }
      }
    } catch (err: any) {
      if (
        !(
          err instanceof AppError &&
          (err.code === ERROR_CODE.VALIDATION_ERROR ||
            err.code === ERROR_CODE.IDEMPOTENCY_CONFLICT)
        )
      ) {
        this.recordExecution(jobName, CRON_JOB_STATUS.FAILED);
        await this.repository
          .createAuditLog({
            actorId: actorContext?.actorId,
            action: AUDIT_ACTION.TRIGGER_CRON_JOB,
            targetType: AUDIT_TARGET_TYPE.CRON_JOB,
            targetId: jobName,
            details: {
              status: CRON_JOB_STATUS.FAILED,
              triggerSource,
              params: effectiveParams,
              durationMs: Date.now() - startTime,
              error: err?.message || "Cron job execution failed",
              ...(executionData ? { partialResult: executionData } : {}),
            },
            ipAddress: actorContext?.ipAddress,
            userAgent: actorContext?.userAgent,
          })
          .catch(() => {});
      }
      throw err;
    } finally {
      await this.releaseExecutionLock(lock);
    }

    const durationMs = Date.now() - startTime;
    this.recordExecution(jobName, CRON_JOB_STATUS.SUCCESS);

    // Ghi duy nhất 1 Audit Log đầy đủ actorContext cho mỗi lượt thực thi
    await this.repository.createAuditLog({
      actorId: actorContext?.actorId,
      action: AUDIT_ACTION.TRIGGER_CRON_JOB,
      targetType: AUDIT_TARGET_TYPE.CRON_JOB,
      targetId: jobName,
      details: {
        status: CRON_JOB_STATUS.SUCCESS,
        triggerSource,
        params: effectiveParams,
        durationMs,
        result: executionData,
      },
      ipAddress: actorContext?.ipAddress,
      userAgent: actorContext?.userAgent,
    });

    return {
      jobName,
      success: true,
      durationMs,
      data: executionData,
    };
  }
}

export const cronService = new CronService();
