# Control-plane image (src/server.ts). Built and checked in CI; never pushed
# or deployed from this repository. The runners (src/runner/main.ts,
# src/runner/vm/main.ts) are NOT containerised: they need host bubblewrap,
# a delegated cgroup v2 subtree and, for the VM runner, /dev/kvm.
#
# Rules enforced by scripts/check-dockerfile.mjs (required CI job):
# every base image pinned by digest, COPY only (no ADD), no secrets in
# ARG/ENV, `npm ci` from the lockfile, final stage runs as a non-root uid.

# Build stage: compile TypeScript with the locked dev dependencies.
FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build

# Runtime stage: distroless Node 22, no shell, no package manager, uid 65532.
# The package has no runtime dependencies, so only dist/ and package.json
# (ESM "type") are copied; no node_modules.
FROM gcr.io/distroless/nodejs22-debian12:nonroot@sha256:13593b7570658e8477de39e2f4a1dd25db2f836d68a0ba771251572d23bb4f8e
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
