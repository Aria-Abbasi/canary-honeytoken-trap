# Canary Honeytoken Trap

Self-hosted deception platform: signed honeytokens, decoy artifacts, a beacon listener, alert
fan-out and a tarpit control plane. The service records every beacon in SQLite (PostgreSQL is
optional) and exposes a JSON API for the incident console.

This initial commit establishes the repository scaffold: environment-driven configuration, the
database schema, structured logging, build tooling and the container deployment manifests.

## Layout

- `canary/` - configuration, persistence and platform modules
- `tests/` - pytest suite (added with the feature commits)
- `web/` - React incident console
- `server/app.py` - ASGI factory entrypoint
- `docker-compose.yml` - application plus PostgreSQL 16

## Development

```bash
make install
make test PYTHON=python3
make lint
make run
```

Configuration is read from the environment; see `.env.example` for every supported variable and
its default.

## License

MIT. See `LICENSE`.
