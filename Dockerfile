# ============================================================================
# Stage 1: Build TypeScript Monorepo (@vpn/shared, node-agent, admin-web, server)
# ============================================================================
FROM node:24-bookworm-slim AS builder

WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/
COPY packages/node-agent/package.json ./packages/node-agent/
COPY packages/admin-web/package.json ./packages/admin-web/
COPY packages/server/package.json ./packages/server/

RUN npm ci

COPY packages ./packages

RUN npm run build && npm prune --omit=dev

# ============================================================================
# Stage 2: Lean Production Runtime (supports both Control Server & Node Agent)
# ============================================================================
FROM node:24-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    iproute2 \
    iptables \
    wireguard-tools \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages/shared/package.json ./packages/shared/package.json
COPY --from=builder /app/packages/shared/dist ./packages/shared/dist
COPY --from=builder /app/packages/node-agent/package.json ./packages/node-agent/package.json
COPY --from=builder /app/packages/node-agent/dist ./packages/node-agent/dist
COPY --from=builder /app/packages/admin-web/dist ./packages/admin-web/dist
COPY --from=builder /app/packages/server/package.json ./packages/server/package.json
COPY --from=builder /app/packages/server/dist ./packages/server/dist
COPY deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod +x /usr/local/bin/docker-entrypoint.sh && mkdir -p /app/data

ENV NODE_ENV=production \
    APP_ROLE=server \
    VPN_DATA_DIR=/app/data \
    VPN_BIND_HOST=0.0.0.0 \
    VPN_HTTPS_PORT=8443

VOLUME ["/app/data", "/etc/wireguard"]

EXPOSE 8443/tcp 51820/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD if [ "$APP_ROLE" = "server" ]; then curl -kfsS https://127.0.0.1:8443/api/health || exit 1; else exit 0; fi

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
