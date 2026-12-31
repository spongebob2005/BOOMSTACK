# Build from the top folder of the repository: docker compose -f dashboard/compose.yaml build
FROM node:24-alpine AS page
WORKDIR /build/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN mkdir -p ../dashboard && npm run build:dashboard

FROM node:24-alpine
ENV NODE_ENV=production HOST=0.0.0.0
WORKDIR /app
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY dashboard/src ./src
COPY --from=page /build/dashboard/public ./public
USER node
EXPOSE 8390
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD wget -qO- http://127.0.0.1:8390/api/health || exit 1
CMD ["node", "src/main.ts"]
