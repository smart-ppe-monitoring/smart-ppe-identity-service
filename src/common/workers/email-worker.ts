import { envConfig } from "../../config/env.config";
import { MailService } from "../services/mail.service";
import { EmailTemplateService } from "../services/email-template.service";
import {
  EMAIL_STATUS,
  EMAIL_MAX_ATTEMPTS,
} from "../constants/notification.constant";
import { FEATURE_FLAGS } from "../constants/system-config.constant";
import { maintenanceCacheService } from "../services/maintenance-cache.service";
import { MAINTENANCE_STATUS } from "../constants/maintenance.constant";
import { systemConfigService } from "../../modules/system-config/system-config.service";
import {
  notificationRepository,
  ClaimedEmailRecord,
} from "../repositories/notification.repository";

const BATCH_SIZE = 20;

export class EmailWorker {
  private intervalId?: ReturnType<typeof setInterval>;
  private isRunning = false;
  private activeBatchPromise?: Promise<void>;

  constructor(
    private readonly configService: {
      isFeatureEnabled(
        flagKey: string,
        defaultState?: boolean,
      ): Promise<boolean>;
    } = systemConfigService,
    private readonly repo: typeof notificationRepository = notificationRepository,
    private readonly mailService: MailService = new MailService(),
    private readonly templateService: EmailTemplateService = new EmailTemplateService(),
  ) {}

  start(): void {
    if (!envConfig.notification.workerEnabled) {
      console.log("[EmailWorker] Disabled (NOTIFICATION_WORKER_ENABLED=false)");
      return;
    }

    const interval = envConfig.notification.workerIntervalMs;
    console.log(`[EmailWorker] Started — polling every ${interval / 1000}s`);

    // Chạy ngay lần đầu
    this.process();

    this.intervalId = setInterval(() => {
      this.process();
    }, interval);
    this.intervalId.unref();
  }

  async stop(): Promise<void> {
    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.intervalId = undefined;
    }
    if (this.activeBatchPromise) {
      await this.activeBatchPromise.catch(() => {});
    }
    console.log("[EmailWorker] Stopped cleanly");
  }

  async process(): Promise<void> {
    if (this.isRunning) return; // Tránh chạy đồng thời nếu job trước chưa xong
    this.isRunning = true;

    this.activeBatchPromise = (async () => {
      try {
        const maintenanceConfig = await maintenanceCacheService.getConfig();
        if (
          maintenanceConfig.enabled &&
          maintenanceConfig.status === MAINTENANCE_STATUS.MAINTENANCE
        ) {
          // Tạm dừng xử lý hàng đợi email khi hệ thống đang ở chế độ bảo trì toàn diện
          return;
        }

        const notificationsEnabled = await this.configService.isFeatureEnabled(
          FEATURE_FLAGS.NOTIFICATIONS_ENABLED,
          true,
        );
        if (!notificationsEnabled) {
          return;
        }

        // Atomic claim via PostgreSQL FOR UPDATE SKIP LOCKED
        const pending = await this.repo.claimPendingEmails(BATCH_SIZE);

        if (!pending || pending.length === 0) {
          return;
        }

        console.log(
          `[EmailWorker] Processing ${pending.length} atomically claimed pending email(s)`,
        );

        await Promise.allSettled(
          pending.map((record: ClaimedEmailRecord) => this.sendOne(record)),
        );
      } catch (error) {
        console.error(
          "[EmailWorker] Unexpected error during processing:",
          error,
        );
      } finally {
        this.isRunning = false;
        this.activeBatchPromise = undefined;
      }
    })();

    await this.activeBatchPromise;
  }

  private async sendOne(record: ClaimedEmailRecord): Promise<void> {
    try {
      const { html, subject } = await this.templateService.renderAsync(
        record.templateKey,
        record.templateData as Record<string, unknown>,
      );

      await this.mailService.sendRaw(
        record.toEmail,
        subject || record.subject,
        html,
      );

      await this.repo.updateEmailStatus(record.id, {
        status: EMAIL_STATUS.SENT,
        sentAt: new Date(),
        attempts: record.attempts + 1,
        lastError: null,
      });

      console.log(
        `[EmailWorker] ✅ Sent email ${record.id} to ${record.toEmail}`,
      );
    } catch (error: any) {
      const newAttempts = record.attempts + 1;
      const newStatus =
        newAttempts >= EMAIL_MAX_ATTEMPTS
          ? EMAIL_STATUS.FAILED
          : EMAIL_STATUS.PENDING;

      await this.repo
        .updateEmailStatus(record.id, {
          status: newStatus,
          attempts: newAttempts,
          lastError: error?.message ?? String(error),
        })
        .catch(() => {
          /* ignore update failure */
        });

      console.error(
        `[EmailWorker] ❌ Failed email ${record.id} (attempt ${newAttempts}/${EMAIL_MAX_ATTEMPTS}):`,
        error?.message,
      );
    }
  }
}

export const emailWorker = new EmailWorker();
