import { MaintenanceConfig } from "@prisma/client";
import IORedis from "ioredis";
import { envConfig } from "../../config/env.config";
import {
  MAINTENANCE_PUBSUB_CHANNEL,
  MAINTENANCE_REDIS_KEY,
  MAINTENANCE_STATUS,
} from "../constants/maintenance.constant";
import { maintenanceRepository } from "../../modules/maintenance/maintenance.repository";

function normalizePayloadStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return Array.from(
    new Set(
      value
        .filter((item): item is string => typeof item === "string")
        .map((item) => item.trim())
        .filter(Boolean),
    ),
  );
}

export interface SharedMaintenancePayload {
  enabled: boolean;
  status: string;
  title: string;
  message: string;
  startAt: string | null;
  estimatedEndAt: string | null;
  bypassRoles: string[];
  bypassPermissions: string[];
  bypassIps: string[];
}

export interface MaintenanceRedisClient {
  set: (key: string, value: string) => Promise<unknown>;
  del: (...keys: string[]) => Promise<unknown>;
}

export function serializeMaintenancePayload(
  config: MaintenanceConfig,
): SharedMaintenancePayload {
  return {
    enabled: Boolean(config.enabled),
    status: config.status,
    title: config.title,
    message: config.message,
    startAt: config.startAt ? new Date(config.startAt).toISOString() : null,
    estimatedEndAt: config.estimatedEndAt
      ? new Date(config.estimatedEndAt).toISOString()
      : null,
    bypassRoles: normalizePayloadStringList(config.bypassRoles),
    bypassPermissions: normalizePayloadStringList(config.bypassPermissions),
    bypassIps: normalizePayloadStringList(config.bypassIps),
  };
}

interface CacheEntry {
  config: MaintenanceConfig;
  expiresAt: number;
}

const isTestEnv =
  process.env.NODE_ENV === "test" ||
  process.argv.some((arg) => arg.includes("test")) ||
  process.env.npm_lifecycle_event === "test";

export class MaintenanceCacheService {
  private cache: CacheEntry | null = null;
  private readonly TTL_MS = 5 * 60 * 1000; // 5 minutes TTL
  private redisPublisher?: IORedis;
  private redisSubscriber?: IORedis;
  private isRedisAvailable = false;

  constructor() {
    if (!isTestEnv && envConfig.redis.enabled) {
      this.initRedisPubSub();
    }
  }

  private initRedisPubSub(): void {
    try {
      const baseRedisOptions = {
        host: envConfig.redis.host,
        port: envConfig.redis.port,
        password: envConfig.redis.password,
        enableReadyCheck: false,
        lazyConnect: true,
        retryStrategy: (times: number) => {
          this.isRedisAvailable = false;
          return Math.min(times * 500, 10_000);
        },
      };

      this.redisPublisher = new IORedis({
        ...baseRedisOptions,
        maxRetriesPerRequest: 2,
        connectTimeout: 3000,
      });
      this.redisSubscriber = new IORedis({
        ...baseRedisOptions,
        maxRetriesPerRequest: null,
      });

      this.redisSubscriber.on("connect", () => {
        this.isRedisAvailable = true;
        this.redisSubscriber?.subscribe(MAINTENANCE_PUBSUB_CHANNEL, (err) => {
          if (err) {
            console.error(
              "[MaintenanceCacheService] Redis subscribe error:",
              err.message,
            );
          }
        });
      });

      this.redisSubscriber.on("ready", () => {
        this.isRedisAvailable = true;
      });

      this.redisSubscriber.on("close", () => {
        this.isRedisAvailable = false;
      });

      this.redisSubscriber.on("end", () => {
        this.isRedisAvailable = false;
      });

      this.redisPublisher.on("ready", () => {
        this.isRedisAvailable = true;
      });

      this.redisPublisher.on("close", () => {
        this.isRedisAvailable = false;
      });

      this.redisPublisher.on("end", () => {
        this.isRedisAvailable = false;
      });

      this.redisSubscriber.on("message", (channel, message) => {
        if (channel === MAINTENANCE_PUBSUB_CHANNEL) {
          try {
            const data = JSON.parse(message);
            if (data?.action === "INVALIDATE") {
              this.cache = null;
            }
          } catch {
            this.cache = null;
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

  async syncRedisState(
    config: MaintenanceConfig,
    redisClient?: MaintenanceRedisClient,
  ): Promise<void> {
    this.set(config);
    const client = redisClient ?? this.redisPublisher;
    if (!client) {
      return;
    }

    try {
      const isMaintenanceActive =
        Boolean(config.enabled) ||
        config.status !== MAINTENANCE_STATUS.ONLINE;
      if (isMaintenanceActive) {
        await client.set(
          MAINTENANCE_REDIS_KEY,
          JSON.stringify(serializeMaintenancePayload(config)),
        );
      } else {
        await client.del(MAINTENANCE_REDIS_KEY);
      }
    } catch (err: any) {
      console.warn(
        "[MaintenanceCacheService] Failed to sync system:maintenance key to Redis:",
        err?.message || err,
      );
    }
  }

  async warmUp(
    key = "DEFAULT",
    redisClient?: MaintenanceRedisClient,
  ): Promise<void> {
    const config = await this.getConfig(key);
    await this.syncRedisState(config, redisClient);
  }

  async getConfig(key = "DEFAULT"): Promise<MaintenanceConfig> {
    const now = Date.now();
    if (this.cache && now < this.cache.expiresAt) {
      return this.cache.config;
    }

    const config = await maintenanceRepository.getOrCreateDefaultConfig(key);

    this.cache = {
      config,
      expiresAt: now + this.TTL_MS,
    };

    return config;
  }

  set(config: MaintenanceConfig): void {
    this.cache = {
      config,
      expiresAt: Date.now() + this.TTL_MS,
    };
  }

  invalidate(): void {
    this.cache = null;

    // Broadcast invalidation message to other cluster workers / pods via Redis Pub/Sub
    if (this.isRedisAvailable && this.redisPublisher) {
      this.redisPublisher
        .publish(
          MAINTENANCE_PUBSUB_CHANNEL,
          JSON.stringify({ action: "INVALIDATE", timestamp: Date.now() }),
        )
        .catch(() => {
          // Ignore publish errors gracefully
        });
    }
  }

  clear(): void {
    this.cache = null;
  }

  async close(): Promise<void> {
    this.cache = null;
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

export const maintenanceCacheService = new MaintenanceCacheService();
