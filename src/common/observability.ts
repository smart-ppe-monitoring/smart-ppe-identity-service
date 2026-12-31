import { Counter } from "prom-client";
import { createStructuredLogger } from "./helpers/structured-logger.helper";
import { createServiceMetrics } from "./helpers/metrics.helper";

export const SERVICE_NAME = "identity-service";

export const serviceLogger = createStructuredLogger(SERVICE_NAME);
export const serviceMetrics = createServiceMetrics(SERVICE_NAME);

export const authEventsTotal = new Counter({
  name: "ppe_auth_events_total",
  help: "Total authentication events processed by identity-service",
  labelNames: ["action", "status"],
  registers: [serviceMetrics.registry],
});
