# syntax=docker/dockerfile:1.7

FROM node:22-alpine AS base
ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
RUN corepack enable && corepack prepare pnpm@11.15.1 --activate
WORKDIR /app

FROM base AS build
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/
COPY apps/api/package.json ./apps/api/
RUN pnpm install --frozen-lockfile --filter @sentinelops/shared --filter @sentinelops/api

COPY packages/shared ./packages/shared
COPY apps/api ./apps/api
RUN pnpm --filter @sentinelops/shared build && pnpm --filter @sentinelops/api build
RUN pnpm --filter @sentinelops/api deploy --legacy --prod /prod/api

FROM node:22-alpine AS runtime
LABEL org.opencontainers.image.title="SentinelOps SOC API" \
      org.opencontainers.image.description="Mini-SIEM & SOC Triage REST + SSE API" \
      org.opencontainers.image.version="0.1.0"

RUN addgroup -g 1001 -S sentinel && adduser -S -u 1001 -G sentinel sentinel
WORKDIR /app

COPY --from=build --chown=sentinel:sentinel /prod/api/node_modules ./node_modules
COPY --from=build --chown=sentinel:sentinel /prod/api/package.json ./package.json
COPY --from=build --chown=sentinel:sentinel /app/apps/api/dist ./dist
COPY --from=build --chown=sentinel:sentinel /app/apps/api/rules ./rules
COPY --from=build --chown=sentinel:sentinel /app/apps/api/migrations ./migrations

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4000
ENV RULES_DIR=/app/rules
ENV MIGRATIONS_DIR=/app/migrations

USER sentinel
EXPOSE 4000

HEALTHCHECK --interval=20s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:4000/api/v1/health').then((r)=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

CMD ["node", "dist/server.js"]
