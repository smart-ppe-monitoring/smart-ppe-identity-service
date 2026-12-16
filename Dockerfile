# ── Stage 1: deps ──
FROM node:22-alpine AS deps
RUN apk add --no-cache libc6-compat openssl git
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.0 --activate
COPY package.json pnpm-lock.yaml ./
COPY prisma ./prisma/
RUN pnpm install --frozen-lockfile

# ── Stage 2: builder ──
FROM node:22-alpine AS builder
RUN apk add --no-cache libc6-compat openssl git
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.0 --activate
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN pnpm exec prisma generate
RUN pnpm build
RUN pnpm prune --prod

# ── Stage 3: runner ──
FROM node:22-alpine AS runner
RUN apk add --no-cache libc6-compat openssl tini
WORKDIR /app
RUN mkdir -p /app/keys && chown -R node:node /app/keys
USER node
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/prisma ./prisma
COPY --from=builder /app/src/common/constants/system-config.constant.ts ./src/common/constants/system-config.constant.ts
COPY package.json ./

EXPOSE 9999
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "dist/server.js"]
