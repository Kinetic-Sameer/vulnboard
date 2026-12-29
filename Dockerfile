# One Dockerfile, three runtime targets (api, web, edge), sharing the build stages.
# docker compose builds each target; see docker-compose.yml.

FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
COPY packages/contracts/package.json packages/contracts/
COPY apps/api/package.json apps/api/
COPY apps/web/package.json apps/web/
COPY apps/risk-summary/package.json apps/risk-summary/
RUN npm ci --no-audit --no-fund

FROM deps AS build
COPY . .
RUN npm run build

# API: production dependencies only, runs as the unprivileged node user.
FROM node:22-alpine AS api-deps
WORKDIR /app
COPY package.json package-lock.json ./
COPY packages/contracts/package.json packages/contracts/
COPY apps/api/package.json apps/api/
RUN npm ci --omit=dev --workspace @vulnboard/api --no-audit --no-fund

FROM node:22-alpine AS api
# Take Alpine's security fixes without waiting for a rebuilt base image.
RUN apk upgrade --no-cache
# Runtime needs only node: drop npm, npx, corepack and yarn (and the old tar they bundle).
RUN rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-*
ENV NODE_ENV=production MIGRATIONS_DIR=/app/db/migrations
WORKDIR /app
COPY --from=api-deps /app/node_modules ./node_modules
COPY --from=build /app/packages/contracts/package.json packages/contracts/
COPY --from=build /app/packages/contracts/dist packages/contracts/dist
COPY --from=build /app/apps/api/package.json apps/api/
COPY --from=build /app/apps/api/dist apps/api/dist
COPY db/migrations db/migrations
# Sample reports, used only by the optional demo seed (see README).
COPY samples samples
USER node
EXPOSE 3000
CMD ["node", "apps/api/dist/server.js"]

# Web: the Angular SSR bundle is self-contained, so no node_modules are needed.
FROM node:22-alpine AS web
# Take Alpine's security fixes without waiting for a rebuilt base image.
RUN apk upgrade --no-cache
# Runtime needs only node: drop npm, npx, corepack and yarn (and the old tar they bundle).
RUN rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-*
ENV NODE_ENV=production PORT=4000
WORKDIR /app
COPY --from=build /app/apps/web/dist/web ./dist/web
USER node
EXPOSE 4000
CMD ["node", "dist/web/server/server.mjs"]

# Edge: nginx in front of everything, also serving the micro-frontend bundles.
FROM nginx:1.31-alpine AS edge
# Take Alpine's security fixes without waiting for a rebuilt base image.
RUN apk upgrade --no-cache
COPY nginx/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/apps/risk-summary/dist/risk-summary /usr/share/nginx/remotes/risk-summary
EXPOSE 8080
