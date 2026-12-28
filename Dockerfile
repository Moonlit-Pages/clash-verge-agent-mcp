# Standardized minimal, non-root Dockerfile for MCP Registry / Glama automated safety & quality inspection.
# Note: Real desktop proxy administration runs natively on the user's host via `npx -y clash-verge-agent-mcp`;
# this container exposes the full read-only MCP stdio schema (`tools/list`, `resources/list`, `prompts/list`).

FROM node:22-alpine AS builder
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml tsconfig.json ./
RUN corepack pnpm install --frozen-lockfile
COPY src ./src
RUN corepack pnpm build && corepack pnpm prune --prod

FROM node:22-alpine AS runtime
LABEL org.opencontainers.image.title="clash-verge-agent-mcp" \
      org.opencontainers.image.description="Review-first MCP server for Clash Verge Rev, Clash Nyanpasu, Mihomo Party & FlClash" \
      org.opencontainers.image.source="https://github.com/Moonlit-Pages/clash-verge-agent-mcp" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
ENV NODE_ENV=production \
    CLASH_VERGE_DIR=/home/node/.config/clash-verge

RUN mkdir -p /home/node/.config/clash-verge/profiles \
    && chown -R node:node /home/node/.config/clash-verge /app

COPY --from=builder --chown=node:node /app/package.json ./package.json
COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/dist ./dist
COPY --chown=node:node server.json glama.json smithery.yaml LICENSE README.md ./

USER node
ENTRYPOINT ["node", "dist/cli.js"]
