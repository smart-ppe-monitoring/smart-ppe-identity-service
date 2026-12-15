import crypto from "node:crypto";
import { Queue, QueueOptions } from "bullmq";
import IORedis from "ioredis";
import { envConfig } from "../../config/env.config";
import {
  WEBHOOK_MAX_ATTEMPTS,
  WEBHOOK_EXPONENTIAL_DELAY_MS,
} from "../constants/integration.constant";

export interface WebhookJobData {
  deliveryId: string;
  webhookEndpointId: string;
  userId: string;
  event: string;
  url: string;
  encryptedSecret: string;
  payload: Record<string, unknown>;
}

export interface WebhookEnqueueOptions {
  jobId?: string;
  isRetry?: boolean;
}

export const WEBHOOK_QUEUE_NAME = "webhook-delivery-queue";

const isTestEnv =
  process.env.NODE_ENV === "test" ||
  process.argv.some((arg) => arg.includes("test")) ||
  process.env.npm_lifecycle_event === "test";

class WebhookQueueService {
  private queue?: Queue<WebhookJobData>;
  private redisConnection?: IORedis;
  private isRedisAvailable = false;
  private inMemoryQueue: Array<{
    id: string;
    data: WebhookJobData;
    attemptsMade: number;
  }> = [];

  constructor() {
    if (!isTestEnv && envConfig.redis.enabled) {
      this.init();
    }
  }

  private init() {
    try {
      this.redisConnection = new IORedis({
        host: envConfig.redis.host,
        port: envConfig.redis.port,
        password: envConfig.redis.password,
        maxRetriesPerRequest: null,
        enableReadyCheck: false,
        lazyConnect: true,
        retryStrategy: (times) => Math.min(times * 500, 10_000),
      });

      this.redisConnection.on("ready", () => {
        this.isRedisAvailable = true;
      });

      this.redisConnection.on("connect", () => {
        this.isRedisAvailable = true;
      });

      this.redisConnection.on("close", () => {
        this.isRedisAvailable = false;
      });

      this.redisConnection.on("end", () => {
        this.isRedisAvailable = false;
      });

      this.redisConnection.on("error", () => {
        this.isRedisAvailable = false;
      });

      this.redisConnection.connect().catch(() => {
        this.isRedisAvailable = false;
      });

      const queueOptions: QueueOptions = {
        connection: this.redisConnection,
        defaultJobOptions: {
          attempts: envConfig.webhook.maxAttempts || WEBHOOK_MAX_ATTEMPTS,
          backoff: {
            type: "exponential",
            delay: WEBHOOK_EXPONENTIAL_DELAY_MS,
          },
          removeOnComplete: true,
          removeOnFail: false,
        },
      };

      this.queue = new Queue<WebhookJobData>(WEBHOOK_QUEUE_NAME, queueOptions);
    } catch {
      this.isRedisAvailable = false;
    }
  }

  private activeInMemoryJobs = 0;
  private readonly MAX_CONCURRENT_IN_MEMORY_JOBS = 5;

  private triggerInMemoryProcessing(): void {
    while (
      this.activeInMemoryJobs < this.MAX_CONCURRENT_IN_MEMORY_JOBS &&
      this.inMemoryQueue.length > 0
    ) {
      const item = this.inMemoryQueue.shift();
      if (!item) break;

      this.activeInMemoryJobs++;
      setImmediate(async () => {
        try {
          const { webhookWorker } = await import("../workers/webhook.worker");
          const finalAttemptIndex = Math.max(
            0,
            (envConfig.webhook.maxAttempts || WEBHOOK_MAX_ATTEMPTS) - 1,
          );
          await webhookWorker.processJob(item.data, finalAttemptIndex);
        } catch (err: any) {
          console.warn(
            `[WebhookQueue] In-memory job execution error for ${item.id}:`,
            err?.message || err,
          );
        } finally {
          this.activeInMemoryJobs--;
          this.triggerInMemoryProcessing();
        }
      });
    }
  }

  /**
   * Xóa job cũ đang ở trạng thái failed/completed trong BullMQ (nếu có) để tránh trùng jobId.
   */
  async removeFailedJob(jobId: string): Promise<boolean> {
    if (!this.isRedisAvailable || !this.queue) {
      return false;
    }

    try {
      const existingJob = await this.queue.getJob(jobId);
      if (!existingJob) {
        return false;
      }

      const state = await existingJob.getState();
      if (state === "failed" || state === "completed") {
        await existingJob.remove();
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  /**
   * Đẩy job webhook vào hàng đợi BullMQ (hoặc fallback in-memory nếu không có Redis).
   */
  async enqueue(
    data: WebhookJobData,
    options?: WebhookEnqueueOptions,
  ): Promise<{ jobId: string }> {
    const targetJobId = options?.jobId
      ? options.jobId
      : options?.isRetry
        ? `${data.deliveryId}-retry-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`
        : data.deliveryId;

    if (this.isRedisAvailable && this.queue) {
      try {
        if (options?.isRetry) {
          await this.removeFailedJob(data.deliveryId);
        }
        const job = await this.queue.add("dispatch-webhook", data, {
          jobId: targetJobId,
        });
        return { jobId: job.id || targetJobId };
      } catch {
        // Fallback in-memory
      }
    }

    // In-memory fallback: giới hạn dung lượng hàng đợi chống rò rỉ RAM
    if (this.inMemoryQueue.length >= 100) {
      this.inMemoryQueue.shift();
    }
    this.inMemoryQueue.push({ id: targetJobId, data, attemptsMade: 0 });

    // Kích hoạt xử lý có giới hạn đồng thời để bảo vệ outbound sockets
    this.triggerInMemoryProcessing();

    return { jobId: targetJobId };
  }

  getQueueInstance(): Queue<WebhookJobData> | undefined {
    return this.queue;
  }

  getRedisConnection(): IORedis | undefined {
    return this.redisConnection;
  }

  async close(): Promise<void> {
    this.inMemoryQueue = [];
    if (this.queue) {
      await this.queue.close().catch(() => {});
    }
    if (this.redisConnection) {
      this.redisConnection.disconnect();
    }
  }
}

export const webhookQueue = new WebhookQueueService();
