#!/usr/bin/env bash
# Starts a local, throw-away S3-compatible server with Object Lock for the
# evidence-store tests: Versity Gateway (Apache-2.0), posix backend with
# versioning, internal IAM, pinned by image digest. No paid service, no real
# credentials: the root key pair is random per start and printed only as
# shell exports for the test process.
#
#   eval "$(scripts/s3-objectlock-local.sh start)"   # exports WASLA_S3_TEST_*
#   npx vitest run tests/evidence-store-s3.test.ts
#   scripts/s3-objectlock-local.sh stop
#
# `down`/`up` stop and restart the server with its data (outage tests);
# `admin` runs the gateway admin CLI (test user creation).
set -euo pipefail
IMAGE="ghcr.io/versity/versitygw@sha256:6c597c8e9f7aa4ea25ebc1c414349949d1b385a08eac84705e1ec2a876bb8158" # v1.12.0
NAME="${WASLA_S3_TEST_CONTAINER:-wasla-evidence-s3}"
PORT="${WASLA_S3_TEST_PORT:-7070}"
ADMIN_PORT="${WASLA_S3_TEST_ADMIN_PORT:-7080}"
DOCKER="${DOCKER:-sudo docker}"

case "${1:-}" in
  start)
    $DOCKER rm -f "$NAME" >/dev/null 2>&1 || true
    ACCESS="root$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    SECRET="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    $DOCKER run -d --name "$NAME" --network host -e RA="$ACCESS" -e RS="$SECRET" \
      --entrypoint /bin/sh "$IMAGE" -c \
      "mkdir -p /data/gw /data/ver /data/iam && exec /usr/local/bin/versitygw --port 127.0.0.1:$PORT --admin-port 127.0.0.1:$ADMIN_PORT --access \"\$RA\" --secret \"\$RS\" --iam-dir /data/iam --quiet posix --versioning-dir /data/ver /data/gw" >/dev/null
    for _ in $(seq 1 50); do
      if curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then break; fi
      sleep 0.2
    done
    echo "export WASLA_S3_TEST_ENDPOINT=http://127.0.0.1:$PORT"
    echo "export WASLA_S3_TEST_ADMIN_ENDPOINT=http://127.0.0.1:$ADMIN_PORT"
    echo "export WASLA_S3_TEST_ROOT_ACCESS_KEY_ID=$ACCESS"
    echo "export WASLA_S3_TEST_ROOT_SECRET_ACCESS_KEY=$SECRET"
    echo "export WASLA_S3_TEST_CONTAINER=$NAME"
    ;;
  stop)
    # Removes the container and its data (all of it test data created by `start`).
    $DOCKER rm -f "$NAME" >/dev/null 2>&1 || true
    ;;
  down)
    # Outage simulation: the server stops, its data is kept.
    $DOCKER stop -t 1 "$NAME" >/dev/null
    ;;
  up)
    $DOCKER start "$NAME" >/dev/null
    for _ in $(seq 1 50); do
      if curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then exit 0; fi
      sleep 0.2
    done
    echo "gateway did not come back" >&2; exit 1
    ;;
  admin)
    shift
    $DOCKER exec "$NAME" /usr/local/bin/versitygw admin --access "$WASLA_S3_TEST_ROOT_ACCESS_KEY_ID" --secret "$WASLA_S3_TEST_ROOT_SECRET_ACCESS_KEY" --endpoint-url "$WASLA_S3_TEST_ADMIN_ENDPOINT" "$@"
    ;;
  *) echo "usage: $0 start|stop|down|up|admin ..." >&2; exit 2 ;;
esac
