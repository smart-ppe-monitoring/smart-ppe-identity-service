import { getTraceContext } from "./trace-context.helper";

export type LogLevel = "debug" | "info" | "warn" | "error";

const LEVEL_PRIORITY: Record<LogLevel | "silent", number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 99,
};

const SENSITIVE_KEY_REGEX =
  /pass(word)?|secret|token|authorization|cookie|private.?key|api.?key|signature|credential/i;

const QUERY_SECRET_REGEX =
  /([?&](?:token|ticket|access_token|refresh_token|api_key|apikey|secret|password)=)[^&#\s]*/gi;

const MAX_REDACT_DEPTH = 6;

/**
 * Làm sạch chuỗi URL để tránh rò rỉ token/secret trên query string.
 */
export function sanitizeLogUrl(rawUrl: string): string {
  return rawUrl.replace(QUERY_SECRET_REGEX, "$1[REDACTED]");
}

/**
 * Đệ quy che giấu (redact) các trường nhạy cảm và xử lý an toàn Error / circular refs.
 */
export function redactSensitiveData(
  value: unknown,
  depth = 0,
  seen: WeakSet<object> = new WeakSet(),
): unknown {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    return sanitizeLogUrl(value);
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (value instanceof Error) {
    const base: Record<string, unknown> = {
      name: value.name,
      message: sanitizeLogUrl(value.message || ""),
    };
    const code = (value as { code?: unknown }).code;
    if (typeof code === "string" || typeof code === "number") {
      base.code = code;
    }
    if (process.env.NODE_ENV !== "production" && value.stack) {
      base.stack = value.stack.slice(0, 2000);
    }
    return base;
  }
  if (typeof value !== "object") {
    return String(value);
  }
  if (seen.has(value)) {
    return "[Circular]";
  }
  if (depth >= MAX_REDACT_DEPTH) {
    return "[MaxDepth]";
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveData(item, depth + 1, seen));
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (SENSITIVE_KEY_REGEX.test(k)) {
      out[k] = "[REDACTED]";
    } else {
      out[k] = redactSensitiveData(v, depth + 1, seen);
    }
  }
  return out;
}

function resolveMinLevel(): LogLevel | "silent" {
  const configured = (process.env.LOG_LEVEL || "").trim().toLowerCase();
  if (
    configured === "debug" ||
    configured === "info" ||
    configured === "warn" ||
    configured === "error" ||
    configured === "silent"
  ) {
    return configured;
  }
  if (process.env.NODE_ENV === "test") {
    return "silent";
  }
  return "info";
}

export interface HttpAccessLogMeta {
  method: string;
  url: string;
  statusCode: number;
  durationMs: number;
  contentLength?: string | number;
  ip?: string;
  userAgent?: string;
}

export interface StructuredLogger {
  debug(message: string, meta?: Record<string, unknown>): void;
  info(message: string, meta?: Record<string, unknown>): void;
  warn(message: string, meta?: Record<string, unknown>): void;
  error(message: string, meta?: Record<string, unknown>): void;
  httpAccess(meta: HttpAccessLogMeta): void;
}

/**
 * Zero-dependency Structured JSON Logger tự động gắn `traceId` và `requestId`
 * từ AsyncLocalStorage trên từng dòng log.
 */
export function createStructuredLogger(serviceName: string): StructuredLogger {
  const emit = (
    level: LogLevel,
    message: string,
    meta?: Record<string, unknown>,
  ): void => {
    const minLevel = resolveMinLevel();
    if (LEVEL_PRIORITY[level] < LEVEL_PRIORITY[minLevel]) {
      return;
    }

    const traceCtx = getTraceContext();
    const record: Record<string, unknown> = {
      timestamp: new Date().toISOString(),
      level,
      service: serviceName,
      message,
    };

    if (traceCtx?.traceId) {
      record.traceId = traceCtx.traceId;
    }
    if (traceCtx?.requestId) {
      record.requestId = traceCtx.requestId;
    }
    if (traceCtx?.source) {
      record.source = traceCtx.source;
    }

    if (meta && typeof meta === "object") {
      const sanitized = redactSensitiveData(meta) as Record<string, unknown>;
      for (const [k, v] of Object.entries(sanitized)) {
        if (
          k === "timestamp" ||
          k === "level" ||
          k === "service" ||
          k === "message"
        ) {
          continue;
        }
        record[k] = v;
      }
    }

    const line = `${JSON.stringify(record)}\n`;
    if (level === "error") {
      process.stderr.write(line);
    } else {
      process.stdout.write(line);
    }
  };

  return {
    debug: (message, meta) => emit("debug", message, meta),
    info: (message, meta) => emit("info", message, meta),
    warn: (message, meta) => emit("warn", message, meta),
    error: (message, meta) => emit("error", message, meta),
    httpAccess: (meta) => {
      const level: LogLevel =
        meta.statusCode >= 500
          ? "error"
          : meta.statusCode >= 400
            ? "warn"
            : meta.url === "/health" ||
                meta.url === "/health/live" ||
                meta.url === "/api/v1/health" ||
                meta.url === "/metrics"
              ? "debug"
              : "info";
      emit(level, "http_request", {
        method: meta.method,
        url: sanitizeLogUrl(meta.url),
        statusCode: meta.statusCode,
        durationMs: Number(meta.durationMs.toFixed(2)),
        ...(meta.contentLength !== undefined
          ? { contentLength: meta.contentLength }
          : {}),
        ...(meta.ip ? { ip: meta.ip } : {}),
        ...(meta.userAgent ? { userAgent: meta.userAgent } : {}),
      });
    },
  };
}
