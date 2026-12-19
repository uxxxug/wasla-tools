# Control-plane image (src/server.ts). Built and checked in CI; never pushed
# or deployed from this repository. The runners (src/runner/main.ts,
# src/runner/vm/main.ts) are NOT containerised: they need host bubblewrap,
# a delegated cgroup v2 subtree and, for the VM runner, /dev/kvm.
#
# Rules enforced by scripts/check-dockerfile.mjs (required CI job):
# every base image pinned by digest, COPY only (no ADD), no secrets in
# ARG/ENV, `npm ci` from the lockfile, final stage runs as a non-root uid.

# Build stage: compile TypeScript with the locked dev dependencies.
# Node 26 everywhere: the same major every CI job runs (26.15.0); the gate
# (scripts/check-dockerfile.mjs) refuses a mismatch. Both stages are Debian 13
# (trixie): distroless publishes Node 26 only on debian13.
FROM node:26.15.0-trixie-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build

# Runtime stage: distroless Node 26, no shell, no package manager, uid 65532.
# The package has no runtime dependencies, so only dist/ and package.json
# (ESM "type") are copied; no node_modules.
FROM gcr.io/distroless/nodejs26-debian13:nonroot@sha256:1999add58ac3e8267655ac284abb7a518edd4bc39c2d41fa77beb50844421661
WORKDIR /app
COPY --from=build --chown=0:0 /src/package.json ./package.json
COPY --from=build --chown=0:0 /src/dist ./dist
# Production posture: the plane refuses to start without TOOL_PLANE_TOKEN,
# Core (CORE_URL) and the Core tool-permission check. Development is never
# the image default.
ENV NODE_ENV=production
USER 65532:65532
EXPOSE 8095
# The distroless entrypoint is /nodejs/bin/node.
CMD ["dist/server.js"]
