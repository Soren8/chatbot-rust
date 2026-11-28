#!/usr/bin/env bash
# Start a locally loaded release image secret-free (same settings as the
# test executor's deploy-local preview) and check it serves / and static JS.
# Usage: smoke-release-image.sh IMAGE
set -euo pipefail

image="${1:?usage: smoke-release-image.sh IMAGE}"
name="chatbot-smoke-$$"
port=18080
base="http://127.0.0.1:${port}"
config="$(mktemp)"
printf '{}' > "$config"
chmod 644 "$config"

cleanup() {
  docker logs "$name" 2>&1 | tail -n 100 || true
  docker rm -f "$name" > /dev/null 2>&1 || true
  rm -f "$config"
}
trap cleanup EXIT

docker run -d --name "$name" \
  --user 10001:10001 \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --tmpfs /app/data:rw,noexec,nosuid,nodev,size=64m,uid=10001,gid=10001 \
  -v "$config:/app/.config.yml:ro" \
  -p "127.0.0.1:${port}:8080" \
  -e SECRET_KEY=ci-smoke-dummy-not-a-secret \
  -e HOST_DATA_DIR=/app/data \
  -e RUST_LOG=info \
  -e LOG_ANSI=false \
  -e CHATBOT_BIND_ADDR=0.0.0.0:8080 \
  -e CHATBOT_STATIC_ROOT=/app/static \
  "$image" > /dev/null

healthy=""
for _ in $(seq 1 60); do
  if [ "$(docker inspect -f '{{.State.Running}}' "$name")" != "true" ]; then
    echo "container exited before becoming healthy" >&2
    exit 1
  fi
  if curl -fsS --max-time 2 "$base/health" > /dev/null 2>&1; then
    healthy=1
    break
  fi
  sleep 2
done
[ -n "$healthy" ] || { echo "/health did not answer within 120s" >&2; exit 1; }

curl -fsSL --max-time 10 "$base/" | grep -qi '<html' \
  || { echo "/ did not return an HTML page" >&2; exit 1; }

content_type="$(curl -fsS --max-time 10 -o /dev/null -w '%{content_type}' "$base/static/chat.js")"
case "$content_type" in
  *javascript*) ;;
  *) echo "/static/chat.js content type '$content_type' is not JavaScript" >&2; exit 1 ;;
esac

echo "release image smoke test passed: /health, /, /static/chat.js"
