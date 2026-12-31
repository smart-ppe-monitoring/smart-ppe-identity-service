import express from "express";
import cors from "cors";
import helmet from "helmet";
import swaggerUi from "swagger-ui-express";
import cookieParser from "cookie-parser";
import {
  errorMiddleware,
  notFoundMiddleware,
} from "./middlewares/error.middleware";
import routes from "./routes";
import securityTxtRoute from "./modules/security-txt/security-txt.route";
import { jwksRoute } from "./modules/jwks/jwks.route";
import { swaggerSpec, swaggerOptions } from "./config/swagger.config";
import {
  rateLimitMiddleware,
  internalRateLimitMiddleware,
} from "./middlewares/rate-limit.middleware";
import { userInternalRouter } from "./modules/users/user.route";
import {
  requestIdMiddleware,
  requireGatewayOrigin,
} from "./middlewares/request-id.middleware";
import { envConfig } from "./config/env.config";
import { serviceLogger, serviceMetrics } from "./common/observability";

const app = express();

app.set("trust proxy", envConfig.trustProxy);

app.use(requestIdMiddleware);
app.use(serviceMetrics.middleware);
app.get("/metrics", serviceMetrics.metricsHandler);
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'none'"],
        scriptSrc: ["'none'"],
        styleSrc: ["'none'"],
        imgSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
  }),
);

const corsOptions: cors.CorsOptions = {
  origin: (origin, callback) => {
    const allowed = envConfig.cors.allowedOrigins.map((o) =>
      o.replace(/\/+$/, ""),
    );
    if (!origin) {
      callback(null, true);
      return;
    }
    const cleanOrigin = origin.replace(/\/+$/, "");
    if (allowed.includes("*")) {
      if (envConfig.nodeEnv !== "production") {
        callback(null, true);
        return;
      }
      // Chặn wildcard '*' trên production
      console.error(
        "[CORS] CORS_ALLOWED_ORIGINS=* is not permitted in production. Configure specific origins.",
      );
      callback(null, false);
      return;
    }
    if (allowed.includes(cleanOrigin)) {
      callback(null, true);
    } else {
      callback(null, false);
    }
  },
  credentials: true,
};
app.use(cors(corsOptions));
app.use((req, res, next) => {
  const startNs = process.hrtime.bigint();
  res.on("finish", () => {
    const durationMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    serviceLogger.httpAccess({
      method: req.method,
      url: req.originalUrl || req.url || "/",
      statusCode: res.statusCode,
      durationMs,
      contentLength: res.getHeader("content-length") as string | number | undefined,
      ip: req.ip,
      userAgent: req.headers["user-agent"],
    });
  });
  next();
});
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true, limit: "2mb" }));
app.use(cookieParser());

import { docsRouter } from "./modules/docs/docs.router";

if (envConfig.nodeEnv !== "production") {
  app.use(
    "/api/docs",
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'", "'unsafe-inline'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", "data:", "https:"],
        },
      },
    }),
  );
  app.use("/api/docs", docsRouter);
  app.get("/openapi.json", (_req, res) => res.status(200).json(swaggerSpec));

  app.use(
    "/api/docs",
    swaggerUi.serve,
    swaggerUi.setup(undefined, swaggerOptions),
  );
}

app.use(securityTxtRoute);
app.use(rateLimitMiddleware, jwksRoute);
app.use(
  "/api/v1/users/internal",
  internalRateLimitMiddleware,
  userInternalRouter,
);
app.use("/api/v1", requireGatewayOrigin, rateLimitMiddleware, routes);

app.use(notFoundMiddleware);
app.use(errorMiddleware);

export default app;
