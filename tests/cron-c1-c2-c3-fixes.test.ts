import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { uuidv7 } from "uuidv7";
import {
  CRON_JOB_NAMES,
  DEFAULT_PUBLISHED_OUTBOX_RETENTION_DAYS,
} from "../src/common/constants/cron.constant";
import { EVENT_NAMES, OUTBOX_STATUS } from "../src/common/constants/event.constant";
import { CronService } from "../src/modules/cron/cron.service";
import { EventBusService, eventBus } from "../src/common/services/event-bus.service";
import { notificationDispatcher } from "../src/common/services/notification-dispatcher.service";
import { systemConfigService } from "../src/modules/system-config/system-config.service";
import { NotificationSubscriber } from "../src/common/subscribers/notification.subscriber";
import { EmailTemplateService } from "../src/common/services/email-template.service";
import { R2Service } from "../src/common/services/r2.service";
import { envConfig } from "../src/config/env.config";
import { r2Config } from "../src/config/r2.config";

describe("Cron C.1 / C.2 / C.3 Remediation Suite", () => {
  // ── C.1: Fallback subscriber in non-standalone mode + digest flow ──────────
  describe("C.1: Summary Digest Email Dispatch (non-standalone subscriber & template)", () => {
    it("renders ACTIVITY_SUMMARY_DIGEST and sends email when NotificationSubscriber handles notification.dispatch_requested", async () => {
      const bus = new EventBusService();
      const sentEmails: Array<{ to: string; subject: string; html: string }> = [];
      const templateService = new EmailTemplateService();
      (templateService as any).renderAsync = async (
        key: string,
        data: Record<string, unknown>,
      ) => templateService.render(key as any, data);

      const subscriber = new NotificationSubscriber(
        {
          sendRaw: async (to: string, subject: string, html: string) => {
            sentEmails.push({ to, subject, html });
          },
        } as any,
        bus,
        { isFeatureEnabled: async () => true },
        { findUserPreferenceForChannel: async () => null },
        templateService,
      );
      subscriber.register();

      const adminId = uuidv7();
      await bus.dispatchDirectly({
        id: uuidv7(),
        name: EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
        payload: {
          userId: adminId,
          channel: "EMAIL",
          toEmail: "admin@smartppe.vn",
          templateKey: "ACTIVITY_SUMMARY_DIGEST",
          templateData: {
            period: "Hàng ngày",
            startDate: "2026-12-05",
            endDate: "2026-12-05",
            newUsersCount: 5,
            activeSessionsCount: 12,
            notificationsSentCount: 40,
            emailsSentCount: 10,
            webhookDeliveriesCount: 3,
            auditLogsCount: 99,
          },
          subject: "Báo cáo tổng kết hoạt động hệ thống",
        },
        timestamp: Date.now(),
        source: "identity-service",
      });

      assert.strictEqual(sentEmails.length, 1);
      assert.strictEqual(sentEmails[0].to, "admin@smartppe.vn");
      assert.match(sentEmails[0].subject, /\[Báo cáo Hàng ngày\]/);
      assert.ok(sentEmails[0].html.includes("2026-12-05"));
      assert.ok(sentEmails[0].html.includes("99"));

      await bus.close();
    });

    it("escapes HTML/CRLF injection in EmailTemplateService.activitySummaryDigest and baseLayout", () => {
      const svc = new EmailTemplateService();
      const res = svc.render("ACTIVITY_SUMMARY_DIGEST" as any, {
        period: "Hàng tuần\r\nX-Evil: 1",
        startDate: "<b>2026-11-30</b>",
        endDate: "2026-12-06",
      });
      assert.ok(!res.subject.includes("\r"));
      assert.ok(!res.subject.includes("\n"));
      assert.ok(!res.html.includes("<b>2026-11-30</b>"));
      assert.ok(res.html.includes("&lt;b&gt;2026-11-30&lt;/b&gt;"));

      const layoutHtml = svc.baseLayout("<img src=x onerror=alert(1)>", "<p>OK</p>");
      assert.ok(!layoutHtml.includes("<img src=x"));
      assert.ok(layoutHtml.includes("&lt;img src=x onerror=alert(1)&gt;"));
    });

    it("rejects CRLF/whitespace in toEmail and runs full CronService -> NotificationDispatcher -> NotificationSubscriber digest flow", async () => {
      const bus = new EventBusService({
        create: async (d: any) => ({ id: uuidv7(), ...d }),
        markPublished: async () => {},
      } as any);
      const sentEmails: Array<{ to: string; subject: string; html: string }> = [];
      const templateService = new EmailTemplateService();
      (templateService as any).renderAsync = async (
        key: string,
        data: Record<string, unknown>,
      ) => templateService.render(key as any, data);

      new NotificationSubscriber(
        {
          sendRaw: async (to: string, subject: string, html: string) => {
            sentEmails.push({ to, subject, html });
          },
        } as any,
        bus,
        { isFeatureEnabled: async () => true },
        { findUserPreferenceForChannel: async () => null },
        templateService,
      ).register();

      // CRLF / whitespace in toEmail must be skipped safely
      await bus.dispatchDirectly({
        id: uuidv7(),
        name: EVENT_NAMES.NOTIFICATION_DISPATCH_REQUESTED,
        payload: {
          userId: uuidv7(),
          channel: "EMAIL",
          toEmail: "admin@smartppe.vn\r\nBcc: evil@attacker.com",
          templateKey: "CUSTOM",
          subject: "<script>alert(1)</script>",
          content: "Test",
        },
        timestamp: Date.now(),
        source: "test",
      });
      assert.strictEqual(sentEmails.length, 0);

      // End-to-end CronService.executeSummaryDigest -> notificationDispatcher -> bus -> NotificationSubscriber
      const origPublish = eventBus.publish.bind(eventBus);
      const origFeature = systemConfigService.isFeatureEnabled.bind(systemConfigService);
      try {
        (systemConfigService as any).isFeatureEnabled = async () => true;
        (eventBus as any).publish = async (name: any, payload: any, opts: any) =>
          bus.publish(name, payload, opts);

        const mockCronRepo: any = {
          findAllJobConfigs: async () => ({}),
          findLatestJobExecutions: async () => ({}),
          createAuditLog: async () => {},
          findAdminUsers: async () => [
            { id: uuidv7(), email: "digest-admin@smartppe.vn", fullName: "Admin" },
          ],
          getActivityStats: async () => ({
            newUsersCount: 7,
            activeSessionsCount: 19,
            notificationsSentCount: 42,
            emailsSentCount: 11,
            webhookDeliveriesCount: 4,
            auditLogsCount: 88,
          }),
        };

        const cronSvc = new CronService(
          mockCronRepo,
          {} as any,
          { registerSchedules: async () => {} } as any,
          notificationDispatcher,
        );
        const res = await cronSvc.executeSummaryDigest({ period: "DAILY" });
        assert.strictEqual(res.recipientCount, 1);
        assert.strictEqual(res.failedCount, 0);

        // Allow in-memory EventBus queue flush
        await new Promise((r) => setTimeout(r, 30));

        assert.strictEqual(sentEmails.length, 1);
        assert.strictEqual(sentEmails[0].to, "digest-admin@smartppe.vn");
        assert.match(sentEmails[0].subject, /\[Báo cáo Hàng ngày\]/);
        assert.ok(sentEmails[0].html.includes("42"));
        assert.ok(sentEmails[0].html.includes("88"));
      } finally {
        (eventBus as any).publish = origPublish;
        (systemConfigService as any).isFeatureEnabled = origFeature;
        await bus.close();
      }
    });
  });

  // ── C.2: Outbox retention vs 7-day weekly-summary-digest ───────────────────
  describe("C.2: Outbox Published Retention Protects 7-Day Weekly Summary Digest", () => {
    it("retains PUBLISHED outbox events for at least 14 days (> 8-day weekly digest lookback)", async () => {
      assert.ok(
        DEFAULT_PUBLISHED_OUTBOX_RETENTION_DAYS >= 14,
        `Expected retention >= 14 days, got ${DEFAULT_PUBLISHED_OUTBOX_RETENTION_DAYS}`,
      );

      let capturedCutoff: Date | null = null;
      const now = Date.now();
      const inMemoryOutbox = [
        {
          id: "evt-2d",
          status: OUTBOX_STATUS.PUBLISHED,
          eventType: EVENT_NAMES.AUTH_VERIFICATION_REQUESTED,
          publishedAt: new Date(now - 2 * 24 * 60 * 60 * 1000),
          createdAt: new Date(now - 2 * 24 * 60 * 60 * 1000),
        },
        {
          id: "evt-6d",
          status: OUTBOX_STATUS.PUBLISHED,
          eventType: EVENT_NAMES.AUTH_USER_REGISTERED,
          publishedAt: new Date(now - 6 * 24 * 60 * 60 * 1000),
          createdAt: new Date(now - 6 * 24 * 60 * 60 * 1000),
        },
        {
          id: "evt-15d",
          status: OUTBOX_STATUS.PUBLISHED,
          eventType: EVENT_NAMES.AUTH_PASSWORD_RESET_REQUESTED,
          publishedAt: new Date(now - 15 * 24 * 60 * 60 * 1000),
          createdAt: new Date(now - 15 * 24 * 60 * 60 * 1000),
        },
      ];

      const mockOutboxRepo = {
        deletePublishedOlderThan: async (cutoffDate: Date) => {
          capturedCutoff = cutoffDate;
          let deleted = 0;
          for (let i = inMemoryOutbox.length - 1; i >= 0; i--) {
            if (
              inMemoryOutbox[i].status === OUTBOX_STATUS.PUBLISHED &&
              inMemoryOutbox[i].publishedAt < cutoffDate
            ) {
              inMemoryOutbox.splice(i, 1);
              deleted += 1;
            }
          }
          return deleted;
        },
      };

      const sentPayloads: any[] = [];
      const mockRepo: any = {
        findAllJobConfigs: async () => ({}),
        findLatestJobExecutions: async () => ({}),
        deleteExpiredTokens: async () => ({
          refreshTokensCount: 0,
          verificationTokensCount: 0,
          passwordResetTokensCount: 0,
        }),
        createAuditLog: async () => {},
        findAdminUsers: async () => [
          { id: uuidv7(), email: "admin@smartppe.vn", fullName: "Admin" },
        ],
        getActivityStats: async (startDate: Date, endDate: Date) => {
          const matched = inMemoryOutbox.filter(
            (e) =>
              e.status === OUTBOX_STATUS.PUBLISHED &&
              e.createdAt >= startDate &&
              e.createdAt <= endDate,
          );
          return {
            newUsersCount: 0,
            activeSessionsCount: 0,
            notificationsSentCount: matched.length,
            emailsSentCount: matched.length,
            webhookDeliveriesCount: 0,
            auditLogsCount: 0,
          };
        },
      };

      const service = new CronService(
        mockRepo,
        {} as any,
        { registerSchedules: async () => {} } as any,
        {
          send: async (ev: any) => {
            sentPayloads.push(ev);
            return true;
          },
        },
        mockOutboxRepo,
      );

      // Simulate daily cleanup-expired-tokens runs BEFORE weekly-summary-digest
      const cleanupRes = await service.triggerJob(
        CRON_JOB_NAMES.CLEANUP_EXPIRED_TOKENS,
      );
      assert.strictEqual(cleanupRes.success, true);
      assert.ok(capturedCutoff !== null);

      const ageDays =
        (Date.now() - (capturedCutoff as Date).getTime()) /
        (24 * 60 * 60 * 1000);
      assert.ok(
        ageDays >= DEFAULT_PUBLISHED_OUTBOX_RETENTION_DAYS - 0.01 &&
          ageDays <= DEFAULT_PUBLISHED_OUTBOX_RETENTION_DAYS + 0.01,
        `Expected cutoff ~${DEFAULT_PUBLISHED_OUTBOX_RETENTION_DAYS} days ago, got ${ageDays.toFixed(2)}`,
      );

      // 2d and 6d events must still be preserved; only 15d event is deleted
      assert.deepStrictEqual(
        inMemoryOutbox.map((e) => e.id),
        ["evt-2d", "evt-6d"],
      );

      // Weekly summary digest still sees both 2d and 6d events
      const weeklyRes = await service.triggerJob(
        CRON_JOB_NAMES.WEEKLY_SUMMARY_DIGEST,
      );
      assert.strictEqual(weeklyRes.success, true);
      assert.strictEqual((weeklyRes.data as any).stats.emailsSentCount, 2);
      assert.strictEqual(sentPayloads.length, 1);
      assert.strictEqual(sentPayloads[0].email.templateData.emailsSentCount, 2);
    });
  });

  // ── C.3: R2Service placeholder guard & docker-compose.yml MinIO/R2 env ────
  describe("C.3: R2Service MinIO Fallback & Docker Compose Local Dev Env", () => {
    it("ignores .env.example placeholder R2_* values and falls back to envConfig.minio", () => {
      const origR2 = { ...r2Config };
      const origMinio = { ...envConfig.minio };

      try {
        (r2Config as any).accountId = "your_r2_account_id";
        (r2Config as any).bucketName = "your_r2_bucket_name";
        (r2Config as any).accessKeyId = "your_r2_access_key_id";
        (r2Config as any).secretAccessKey = "your_r2_secret_access_key";
        (r2Config as any).publicBaseUrl = "https://your-public-r2-url.r2.dev";

        (envConfig.minio as any).endpoint = "http://ppe-minio:9000";
        (envConfig.minio as any).publicEndpoint = "http://localhost:9000";
        (envConfig.minio as any).accessKeyId = "minio_admin";
        (envConfig.minio as any).secretAccessKey = "minio_admin_secret";
        (envConfig.minio as any).bucketEvidences = "ppe-evidences";
        (envConfig.minio as any).forcePathStyle = true;

        const r2 = new R2Service();
        assert.strictEqual(r2.getEndpoint(), "http://ppe-minio:9000");
        assert.strictEqual(r2.getPublicEndpoint(), "http://localhost:9000");
        assert.strictEqual(
          r2.getPublicBaseUrl(),
          "http://localhost:9000/ppe-evidences",
        );
        assert.strictEqual(
          r2.getPublicUrl("avatars/u1/test.webp"),
          "http://localhost:9000/ppe-evidences/avatars/u1/test.webp",
        );

        // Even if R2_PUBLIC_BASE_URL holds a leftover custom URL while R2_ACCOUNT_ID is unset, MinIO mode uses MinIO publicEndpoint
        (r2Config as any).accountId = "";
        (r2Config as any).publicBaseUrl = "https://stale-r2.example.com";
        const r2MinioOnly = new R2Service();
        assert.strictEqual(
          r2MinioOnly.getPublicBaseUrl(),
          "http://localhost:9000/ppe-evidences",
        );
      } finally {
        Object.assign(r2Config, origR2);
        Object.assign(envConfig.minio, origMinio);
      }
    });

    it("uses Cloudflare R2 endpoint when real R2_ACCOUNT_ID is configured", () => {
      const r2 = new R2Service({
        accountId: "abc123realaccount",
        bucketName: "prod-avatars",
        accessKeyId: "real-key",
        secretAccessKey: "real-secret",
        publicBaseUrl: "https://cdn.smartppe.vn",
      });
      assert.strictEqual(
        r2.getEndpoint(),
        "https://abc123realaccount.r2.cloudflarestorage.com",
      );
      assert.strictEqual(r2.getPublicBaseUrl(), "https://cdn.smartppe.vn");
    });

    it("prefers explicit S3_ENDPOINT over configured R2_ACCOUNT_ID for Docker local MinIO", () => {
      const origR2 = { ...r2Config };
      const origMinio = { ...envConfig.minio };
      const origS3Endpoint = process.env.S3_ENDPOINT;

      try {
        (r2Config as any).accountId = "abc123realaccount";
        (r2Config as any).publicBaseUrl = "https://cdn.smartppe.vn";
        (envConfig.minio as any).endpoint = "http://ppe-minio:9000";
        (envConfig.minio as any).publicEndpoint = "http://localhost:9000";
        (envConfig.minio as any).accessKeyId = "minio_admin";
        (envConfig.minio as any).secretAccessKey = "minio_admin_secret";
        (envConfig.minio as any).bucketEvidences = "ppe-evidences";
        (envConfig.minio as any).forcePathStyle = true;
        process.env.S3_ENDPOINT = "http://ppe-minio:9000";

        const r2 = new R2Service();
        assert.strictEqual(r2.getEndpoint(), "http://ppe-minio:9000");
        assert.strictEqual(
          r2.getPublicBaseUrl(),
          "http://localhost:9000/ppe-evidences",
        );
      } finally {
        if (origS3Endpoint === undefined) {
          delete process.env.S3_ENDPOINT;
        } else {
          process.env.S3_ENDPOINT = origS3Endpoint;
        }
        Object.assign(r2Config, origR2);
        Object.assign(envConfig.minio, origMinio);
      }
    });

    it("smart-ppe-infra/docker-compose.yml passes PPE_MINIO_* and R2_* env vars to identity-service", (t) => {
      const composePath = path.resolve(
        process.cwd(),
        "../smart-ppe-infra/docker-compose.yml",
      );
      if (!fs.existsSync(composePath)) {
        t.skip("Sibling smart-ppe-infra/docker-compose.yml not present");
        return;
      }

      const raw = fs.readFileSync(composePath, "utf-8");
      const identityBlockMatch = raw.match(
        /identity-service:[\s\S]*?(?=\n\s*# ── 8\. Site Service)/,
      );
      assert.ok(identityBlockMatch, "identity-service block must exist");
      const block = identityBlockMatch[0];

      for (const envVar of [
        "NOTIFICATION_SERVICE_STANDALONE=true",
        "S3_ENDPOINT=http://ppe-minio:9000",
        "PPE_MINIO_ENDPOINT=http://ppe-minio:9000",
        "PPE_MINIO_PUBLIC_ENDPOINT=",
        "PPE_MINIO_ROOT_USER=",
        "PPE_MINIO_ROOT_PASSWORD=",
        "PPE_MINIO_BUCKET_EVIDENCES=",
        "PPE_MINIO_FORCE_PATH_STYLE=",
        "R2_ACCOUNT_ID=",
        "R2_BUCKET_NAME=",
        "R2_ACCESS_KEY_ID=",
        "R2_SECRET_ACCESS_KEY=",
      ]) {
        assert.ok(
          block.includes(envVar),
          `docker-compose.yml identity-service missing ${envVar}`,
        );
      }
    });
  });
});
