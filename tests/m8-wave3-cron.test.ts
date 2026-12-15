import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { CronService } from "../src/modules/cron/cron.service";
import {
  CRON_JOB_NAMES,
  CRON_JOB_STATUS,
} from "../src/common/constants/cron.constant";
import { triggerCronJobSchema } from "../src/modules/cron/cron.validation";
import { envConfig } from "../src/config/env.config";
import { AppError } from "../src/common/errors/app-error";
import { ERROR_CODE } from "../src/common/errors/error-code";

describe("M8 Wave 3 Cron Hardening & Cross-Service Jobs", () => {
  it("strips unknown keys from triggerCronJobSchema.params (no .passthrough())", () => {
    const parsed = triggerCronJobSchema.safeParse({
      params: {
        retentionDays: 45,
        maliciousExtra: "drop table audit_logs",
      },
    });
    assert.equal(parsed.success, true);
    if (parsed.success) {
      assert.equal(parsed.data.params.retentionDays, 45);
      assert.equal((parsed.data.params as any).maliciousExtra, undefined);
    }
  });

  it("enforces per-job distributed lock across concurrent triggerJob calls", async () => {
    let releaseFirstRun!: () => void;
    const mockRepo: any = {
      deleteAuditLogsOlderThan: async () =>
        new Promise<number>((resolve) => {
          releaseFirstRun = () => resolve(5);
        }),
      createAuditLog: async () => {},
      findLatestJobExecutions: async () => ({}),
    };

    const lockedKeys = new Set<string>();
    const mockRedisLock: any = {
      status: "ready",
      set: async (key: string, token: string, _px: string, _ttl: number, nx: string) => {
        if (nx === "NX" && lockedKeys.has(key)) {
          return null;
        }
        lockedKeys.add(key);
        return "OK";
      },
      eval: async (_lua: string, _n: number, key: string) => {
        lockedKeys.delete(key);
        return 1;
      },
    };

    const serviceA = new CronService(mockRepo, {} as any, {} as any, {} as any, {} as any, {
      lockRedisClient: mockRedisLock,
      enablePubSub: false,
    });
    const serviceB = new CronService(mockRepo, {} as any, {} as any, {} as any, {} as any, {
      lockRedisClient: mockRedisLock,
      enablePubSub: false,
    });

    const firstRunPromise = serviceA.triggerJob(
      CRON_JOB_NAMES.CLEANUP_AUDIT_LOGS,
      { retentionDays: 45 },
      { actorId: "admin-1" },
    );

    // Give first run a microtask to enter deleteAuditLogsOlderThan while lock is held
    await new Promise((r) => setTimeout(r, 10));

    // Concurrent trigger on another instance using shared Redis lock must fail with 409 IDEMPOTENCY_CONFLICT
    await assert.rejects(
      () =>
        serviceB.triggerJob(
          CRON_JOB_NAMES.CLEANUP_AUDIT_LOGS,
          { retentionDays: 45 },
          { actorId: "admin-2" },
        ),
      (err: AppError) =>
        err.statusCode === 409 && err.code === ERROR_CODE.IDEMPOTENCY_CONFLICT,
    );

    releaseFirstRun();
    const res = await firstRunPromise;
    assert.equal(res.success, true);
    assert.equal(lockedKeys.size, 0);
  });

  it("propagates FAILED status cleanly when R2 upload cleanup or all digest emails fail", async () => {
    const auditLogs: any[] = [];
    const oldDate = new Date(Date.now() - 48 * 60 * 60 * 1000);

    const failR2Service = new CronService(
      {
        getAllUserAvatarUrls: async () => [],
        createAuditLog: async (e: any) => auditLogs.push(e),
        findLatestJobExecutions: async () => ({}),
      } as any,
      {
        listObjects: async () => [{ key: "avatars/u1/fail.png", lastModified: oldDate }],
        deleteFiles: async () => ({
          deletedKeys: [],
          failedKeys: ["avatars/u1/fail.png"],
        }),
      } as any,
      {} as any,
      {} as any,
      {} as any,
      { lockRedisClient: null, enablePubSub: false },
    );

    await assert.rejects(
      () =>
        failR2Service.triggerJob(
          CRON_JOB_NAMES.CLEANUP_UNCONFIRMED_UPLOADS,
          { maxAgeHours: 24 },
          { actorId: "admin-1" },
        ),
      (err: AppError) => err.statusCode === 502 && err.code === ERROR_CODE.BAD_GATEWAY,
    );
    assert.equal(auditLogs.length, 1);
    assert.equal(auditLogs[0].details.status, CRON_JOB_STATUS.FAILED);

    const failDigestService = new CronService(
      {
        getActivityStats: async () => ({
          newUsersCount: 1,
          activeSessionsCount: 2,
          notificationsSentCount: 0,
          emailsSentCount: 0,
          webhookDeliveriesCount: 0,
          auditLogsCount: 3,
        }),
        findAdminUsers: async () => [
          { id: "adm-1", email: "adm1@smartppe.local", fullName: "Admin 1" },
        ],
        createAuditLog: async (e: any) => auditLogs.push(e),
        findLatestJobExecutions: async () => ({}),
      } as any,
      {} as any,
      {} as any,
      {
        send: async () => {
          throw new Error("SMTP connection refused");
        },
      } as any,
      {} as any,
      { lockRedisClient: null, enablePubSub: false },
    );

    await assert.rejects(
      () =>
        failDigestService.triggerJob(
          CRON_JOB_NAMES.DAILY_SUMMARY_DIGEST,
          {},
          { actorId: "admin-1" },
        ),
      (err: AppError) => err.statusCode === 502 && err.code === ERROR_CODE.BAD_GATEWAY,
    );
    assert.equal(auditLogs.length, 2);
    assert.equal(auditLogs[1].details.status, CRON_JOB_STATUS.FAILED);
  });

  it("pulls PPE summary stats from reporting-service and dispatches aggregate-daily & media-cleanup cron jobs", async () => {
    const origToken = envConfig.internalService.token;
    const calledUrls: Array<{ url: string; method: string; body?: string }> = [];
    const sentTemplates: any[] = [];

    try {
      (envConfig.internalService as any).token = "test-m2m-secret-token";

      const mockFetch: any = async (url: string, init: any) => {
        calledUrls.push({
          url: String(url),
          method: init?.method || "GET",
          body: init?.body,
        });
        if (String(url).includes("/statistics/internal/summary")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              success: true,
              data: {
                totalIncidents: 14,
                openIncidents: 2,
                resolvedIncidents: 11,
                trueViolations: 13,
                falseAlarms: 1,
                complianceRate: 88.5,
              },
            }),
          };
        }
        return {
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            data: { aggregatedCount: 3, skippedCount: 0, unconfirmedCleaned: 2 },
          }),
        };
      };

      const service = new CronService(
        {
          getActivityStats: async () => ({
            newUsersCount: 2,
            activeSessionsCount: 5,
            notificationsSentCount: 4,
            emailsSentCount: 2,
            webhookDeliveriesCount: 0,
            auditLogsCount: 10,
          }),
          findAdminUsers: async () => [
            { id: "adm-1", email: "adm@smartppe.local", fullName: "Admin" },
          ],
          createAuditLog: async () => {},
          findLatestJobExecutions: async () => ({}),
        } as any,
        {} as any,
        {} as any,
        {
          send: async (msg: any) => {
            sentTemplates.push(msg.email.templateData);
            return true;
          },
        } as any,
        {} as any,
        { lockRedisClient: null, internalFetch: mockFetch, enablePubSub: false },
      );

      // 1. Summary digest pulls PPE stats from reporting-service
      const digest = await service.triggerJob(CRON_JOB_NAMES.DAILY_SUMMARY_DIGEST);
      assert.equal(digest.success, true);
      assert.equal(sentTemplates[0].totalIncidents, 14);
      assert.equal(sentTemplates[0].complianceRate, 88.5);

      // 2. Daily reporting rollup cron job calls reporting-service
      const rollup = await service.triggerJob(
        CRON_JOB_NAMES.AGGREGATE_DAILY_STATISTICS,
        { statDate: "2026-12-14" },
      );
      assert.equal(rollup.success, true);
      assert.ok(
        calledUrls.some(
          (c) =>
            c.method === "POST" &&
            c.url.endsWith("/api/v1/statistics/internal/aggregate-daily"),
        ),
      );

      // 3. Media orphan cleanup cron job calls media-service (and rejects retentionDays < 30)
      await assert.rejects(
        () =>
          service.triggerJob(CRON_JOB_NAMES.CLEANUP_MEDIA_ORPHAN_FILES, {
            retentionDays: 10,
          }),
        (err: AppError) =>
          err.statusCode === 400 && err.code === ERROR_CODE.VALIDATION_ERROR,
      );

      const cleanup = await service.triggerJob(
        CRON_JOB_NAMES.CLEANUP_MEDIA_ORPHAN_FILES,
        { maxAgeHours: 48, retentionDays: 45 },
      );
      assert.equal(cleanup.success, true);
      assert.ok(
        calledUrls.some(
          (c) =>
            c.method === "POST" &&
            c.url.endsWith("/api/v1/files/internal/cleanup"),
        ),
      );
    } finally {
      (envConfig.internalService as any).token = origToken;
    }
  });
});

