import crypto from "node:crypto";
import {
  Registry,
  Counter,
  Histogram,
  Gauge,
  collectDefaultMetrics,
} from "prom-client";

interface MetricRequestLike {
  method?: string;
  path?: string;
  baseUrl?: string;
  originalUrl?: string;
  route?: { path?: string | string[] };
  headers: Record<string, string | string[] | undefined>;
}

interface MetricResponseLike {
  statusCode: number;
  set(field: string, value: string): unknown;
  status(code: number): MetricResponseLike;
  send(body?: unknown): unknown;
  json(body?: unknown): unknown;
  on(event: string, listener: () => void): unknown;
}

type MetricNextLike = (err?: unknown) => void;

export type MetricMiddleware = (
  req: MetricRequestLike,
  res: MetricResponseLike,
  next: MetricNextLike,
) => void;

export type MetricsHandler = (
  req: MetricRequestLike,
  res: MetricResponseLike,
) => Promise<void>;

const UUID_SEGMENT_REGEX =
  /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const LONG_HEX_SEGMENT_REGEX = /\b[0-9a-f]{16,}\b/gi;
const NUMERIC_SEGMENT_REGEX = /\b\d+\b/g;

/**
 * Chuẩn hóa đường dẫn route cho Prometheus label `route` để tránh cardinality explosion.
 */
export function normalizeMetricRoute(req: {
  baseUrl?: string;
  route?: { path?: string | string[] };
  path?: string;
  originalUrl?: string;
}): string {
  const routePath = req.route?.path;
  if (typeof routePath === "string") {
    const joined = `${req.baseUrl || ""}${routePath}`;
    return joined === "" ? "/" : joined.replace(/\/+$/, "") || "/";
  }
  const raw = (req.originalUrl || req.path || "/").split("?")[0] || "/";
  return (
    raw
      .replace(UUID_SEGMENT_REGEX, ":uuid")
      .replace(LONG_HEX_SEGMENT_REGEX, ":hash")
      .replace(NUMERIC_SEGMENT_REGEX, ":id")
      .slice(0, 128) || "/"
  );
}

function timingSafeTokenMatch(incoming: string, expected: string): boolean {
  const a = Buffer.from(incoming, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export interface ServiceMetrics {
  registry: Registry;
  httpRequestsTotal: Counter<string>;
  httpRequestDurationSeconds: Histogram<string>;
  httpRequestsInFlight: Gauge<string>;
  middleware: MetricMiddleware;
  metricsHandler: MetricsHandler;
}

/**
 * Khởi tạo bộ Prometheus Registry cô lập kèm HTTP RED metrics cho từng microservice.
 */
export function createServiceMetrics(
  serviceName: string,
  options?: { collectDefault?: boolean },
): ServiceMetrics {
  const registry = new Registry();
  registry.setDefaultLabels({ service: serviceName });

  if (options?.collectDefault !== false) {
    collectDefaultMetrics({ register: registry });
  }

  const httpRequestsTotal = new Counter({
    name: "http_requests_total",
    help: "Total number of HTTP requests processed",
    labelNames: ["method", "route", "status_code"],
    registers: [registry],
  });

  const httpRequestDurationSeconds = new Histogram({
    name: "http_request_duration_seconds",
    help: "HTTP request duration in seconds",
    labelNames: ["method", "route", "status_code"],
    buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
    registers: [registry],
  });

  const httpRequestsInFlight = new Gauge({
    name: "http_requests_in_flight",
    help: "Number of HTTP requests currently being processed",
    labelNames: ["method"],
    registers: [registry],
  });

  const middleware: MetricMiddleware = (
    req: MetricRequestLike,
    res: MetricResponseLike,
    next: MetricNextLike,
  ): void => {
    const reqPath = (req.path || req.originalUrl || "").split("?")[0];
    if (reqPath === "/metrics") {
      next();
      return;
    }

    const method = (req.method || "GET").toUpperCase();
    const startNs = process.hrtime.bigint();
    httpRequestsInFlight.inc({ method });

    let recorded = false;
    const record = (): void => {
      if (recorded) return;
      recorded = true;
      httpRequestsInFlight.dec({ method });
      const durationSec = Number(process.hrtime.bigint() - startNs) / 1e9;
      const route = normalizeMetricRoute(req);
      const statusCode = String(res.statusCode || 200);
      httpRequestsTotal.inc({ method, route, status_code: statusCode });
      httpRequestDurationSeconds.observe(
        { method, route, status_code: statusCode },
        durationSec,
      );
    };

    res.on("finish", record);
    res.on("close", record);
    next();
  };

  const metricsHandler: MetricsHandler = async (
    req: MetricRequestLike,
    res: MetricResponseLike,
  ): Promise<void> => {
    const requiredToken = (process.env.METRICS_TOKEN || "").trim();
    if (requiredToken.length > 0) {
      const authHeader =
        typeof req.headers.authorization === "string"
          ? req.headers.authorization
          : "";
      const bearerToken = authHeader.startsWith("Bearer ")
        ? authHeader.slice(7).trim()
        : "";
      const headerToken =
        typeof req.headers["x-metrics-token"] === "string"
          ? req.headers["x-metrics-token"].trim()
          : "";
      const provided = bearerToken || headerToken;
      if (!provided || !timingSafeTokenMatch(provided, requiredToken)) {
        res.status(403).json({
          success: false,
          message: "Access denied: invalid or missing metrics token.",
          code: "FORBIDDEN",
        });
        return;
      }
    }

    try {
      res.set("Content-Type", registry.contentType);
      res.set("Cache-Control", "no-store");
      res.status(200).send(await registry.metrics());
    } catch {
      res.status(500).send("metrics_collection_error");
    }
  };

  return {
    registry,
    httpRequestsTotal,
    httpRequestDurationSeconds,
    httpRequestsInFlight,
    middleware,
    metricsHandler,
  };
}
