# Compose deployment samples

These files are **overrides** for the root [`docker-compose.yml`](../../docker-compose.yml). They do not run standalone.

## Production-style

```bash
docker compose \
  -f docker-compose.yml \
  -f deploy/compose/docker-compose.prod.override.yml \
  up -d --build
```

- Release Rust build
- JSON logs (`LOG_FORMAT=json`, `LOG_ANSI=false`)

## Development

```bash
docker compose \
  -f docker-compose.yml \
  -f deploy/compose/docker-compose.dev.override.yml \
  up --build
```

- Debug Rust build
- Plain logs, shorter background session purge interval

## CI build cache

`docker-compose.ci.override.yml` exports the `tests` image's layer cache for GitHub Actions. Docker's default driver cannot export caches, so do not use it for local builds.

## Environment

Provider API keys come from the host `.env` consumed by Compose. Data persists under `./data`, including the server secret `data/secret_key`. Voice runs separately from the chatbot-voice repo's compose.