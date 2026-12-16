import express from "express";
import cors from "cors";
import helmet from "helmet";
import morgan from "morgan";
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

const app = express();

app.set("trust proxy", envConfig.trustProxy);

app.use(requestIdMiddleware);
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
morgan.token("sanitized-url", (req: express.Request) => {
  const raw = req.originalUrl || req.url || "/";
  return raw.replace(
    /([?&](?:token|ticket|access_token)=)[^&]*/gi,
    "$1[REDACTED]",
  );
});
app.use(
  morgan(
    envConfig.nodeEnv === "production"
      ? ':remote-addr - :remote-user [:date[clf]] ":method :sanitized-url HTTP/:http-version" :status :res[content-length] ":referrer" ":user-agent"'
      : ":method :sanitized-url :status :response-time ms - :res[content-length]",
  ),
);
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
