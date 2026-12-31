import { AsyncLocalStorage } from "node:async_hooks";
import { uuidv7 } from "./uuid.helper";

/**
 * Regex kiểm tra Trace ID / Correlation ID an toàn:
 * Cho phép alphanumeric, dấu chấm, gạch dưới, hai chấm, gạch ngang (1-128 ký tự).
 * Chống CRLF injection, HTTP Response Splitting và Log Injection.
 */
export const SAFE_TRACE_ID_REGEX = /^[a-zA-Z0-9._:-]{1,128}$/;

export type TraceSource = "http" | "kafka" | "outbox" | "worker" | "internal";

export interface TraceContext {
  traceId: string;
  requestId: string;
  service?: string;
  source?: TraceSource;
}

const traceStorage = new AsyncLocalStorage<TraceContext>();

/**
 * Kiểm tra xem giá trị có phải Trace ID hợp lệ và an toàn hay không.
 */
export function isValidTraceId(id: unknown): id is string {
  return typeof id === "string" && SAFE_TRACE_ID_REGEX.test(id);
}

/**
 * Chạy callback đồng bộ hoặc bất đồng bộ bên trong một ngữ cảnh Trace ID (AsyncLocalStorage).
 * Nếu `ctx.traceId` thiếu hoặc không hợp lệ, tự động sinh UUIDv7 mới.
 */
export function runWithTraceContext<T>(
  ctx: Partial<TraceContext> & { traceId?: string },
  fn: () => T,
): T {
  const existing = traceStorage.getStore();
  const traceId = isValidTraceId(ctx.traceId)
    ? ctx.traceId
    : isValidTraceId(ctx.requestId)
      ? ctx.requestId
      : isValidTraceId(existing?.traceId)
        ? existing.traceId
        : uuidv7();
  const requestId = isValidTraceId(ctx.requestId) ? ctx.requestId : traceId;

  const store: TraceContext = {
    traceId,
    requestId,
    service: ctx.service ?? existing?.service,
    source: ctx.source ?? existing?.source,
  };

  return traceStorage.run(store, fn);
}

/**
 * Lấy toàn bộ ngữ cảnh trace hiện tại từ AsyncLocalStorage.
 */
export function getTraceContext(): TraceContext | undefined {
  return traceStorage.getStore();
}

/**
 * Lấy Trace ID hiện tại từ AsyncLocalStorage (undefined nếu ngoài ngữ cảnh request/event).
 */
export function getTraceId(): string | undefined {
  return traceStorage.getStore()?.traceId;
}

/**
 * Lấy Trace ID hiện tại hoặc sinh UUIDv7 mới nếu chưa có ngữ cảnh.
 */
export function getOrCreateTraceId(): string {
  return traceStorage.getStore()?.traceId ?? uuidv7();
}

function coerceHeaderValue(raw: unknown): string | undefined {
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    return isValidTraceId(trimmed) ? trimmed : undefined;
  }
  if (Array.isArray(raw) && raw.length > 0) {
    return coerceHeaderValue(raw[0]);
  }
  if (Buffer.isBuffer(raw)) {
    const decoded = raw.toString("utf8").trim();
    return isValidTraceId(decoded) ? decoded : undefined;
  }
  if (raw instanceof Uint8Array) {
    const decoded = Buffer.from(raw).toString("utf8").trim();
    return isValidTraceId(decoded) ? decoded : undefined;
  }
  return undefined;
}

/**
 * Trích xuất Trace ID từ HTTP hoặc Kafka headers (không phân biệt hoa thường).
 * Ưu tiên `x-trace-id`, fallback sang `x-request-id`.
 */
export function extractTraceIdFromHeaders(
  headers: Record<string, unknown> | undefined,
): string | undefined {
  if (!headers || typeof headers !== "object") {
    return undefined;
  }

  let requestIdCandidate: string | undefined;
  for (const [rawKey, rawVal] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    if (key === "x-trace-id") {
      const candidate = coerceHeaderValue(rawVal);
      if (candidate) return candidate;
    } else if (key === "x-request-id" && !requestIdCandidate) {
      requestIdCandidate = coerceHeaderValue(rawVal);
    }
  }
  return requestIdCandidate;
}

/**
 * Dựng HTTP/Kafka headers có gắn sẵn `x-trace-id` và `x-request-id` từ AsyncLocalStorage.
 */
export function buildTraceHeaders(
  extra?: Record<string, string>,
  overrideTraceId?: string,
): Record<string, string> {
  const result: Record<string, string> = extra ? { ...extra } : {};
  const tid = isValidTraceId(overrideTraceId) ? overrideTraceId : getTraceId();
  if (tid) {
    result["x-trace-id"] = tid;
    result["x-request-id"] = tid;
  }
  return result;
}

/**
 * Đính kèm `_traceId` vào payload trước khi lưu bảng `outbox_events` (không cần migration DB).
 */
export function attachTraceIdToPayload<T extends Record<string, unknown>>(
  payload: T,
  traceId?: string,
): T & { _traceId?: string } {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return payload;
  }
  const tid = isValidTraceId(traceId)
    ? traceId
    : isValidTraceId(payload._traceId)
      ? payload._traceId
      : isValidTraceId(payload.traceId)
        ? payload.traceId
        : getTraceId();
  if (!tid) {
    return payload;
  }
  return {
    ...payload,
    _traceId: tid,
  };
}

/**
 * Trích xuất Trace ID từ event payload hoặc outbox record (`_traceId` hoặc `traceId`).
 */
export function extractTraceIdFromPayload(payload: unknown): string | undefined {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return undefined;
  }
  const record = payload as Record<string, unknown>;
  if (isValidTraceId(record._traceId)) {
    return record._traceId;
  }
  if (isValidTraceId(record.traceId)) {
    return record.traceId;
  }
  const nested = record.payload;
  if (nested && typeof nested === "object" && !Array.isArray(nested)) {
    const nestedRec = nested as Record<string, unknown>;
    if (isValidTraceId(nestedRec._traceId)) {
      return nestedRec._traceId;
    }
    if (isValidTraceId(nestedRec.traceId)) {
      return nestedRec.traceId;
    }
  }
  return undefined;
}
