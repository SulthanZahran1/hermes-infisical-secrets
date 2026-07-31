# Hermes Infisical Secrets Plugin

An [Infisical](https://infisical.com) secret source plugin for [Hermes Agent](https://github.com/NousResearch/hermes-agent).

Resolves secrets from Infisical Cloud (or self-hosted Infisical) at process startup using the `infisical` CLI. After `~/.hermes/.env` loads and before Hermes reads credentials, this source fetches secrets from an Infisical project/environment and returns them to the orchestrator, which applies them to `os.environ` with proper precedence, conflict detection, and provenance.

## Installation

```bash
hermes plugins install SulthanZahran1/hermes-infisical-secrets
```

Or manually:

```bash
git clone https://github.com/SulthanZahran1/hermes-infisical-secrets.git \
  ~/.hermes/plugins/infisical
```

## Prerequisites

1. **Infisical CLI** installed:

   ```bash
   npm install -g @infisical/cli
   ```

2. **Logged in** to Infisical Cloud (or self-hosted):

   ```bash
   infisical login
   ```

3. **A project linked** via `.infisical.json`:

   ```bash
   infisical init    # interactive: pick org + project, writes .infisical.json
   ```

## Configuration

In `~/.hermes/config.yaml`:

```yaml
secrets:
  infisical:
    enabled: true
    env: dev                    # Infisical environment slug (dev, prod, ...)
    # project_config_dir: ""    # Dir with .infisical.json (empty = auto-discover)
    # binary_path: ""           # Pin infisical binary (empty = resolve via PATH)
    # cache_ttl_seconds: 300    # In-process cache TTL; 0 disables
    # override_existing: true   # Overwrite .env/shell values (default: true)
```

## How it works

This plugin implements the [`SecretSource`](https://github.com/NousResearch/hermes-agent/blob/main/agent/secret_sources/base.py) ABC from Hermes's secret-source framework.

- **Shape: bulk** — injects all secrets from the configured Infisical environment.
- **Precedence** — mapped sources (like 1Password `op://` bindings) take priority over this bulk source on contested vars. The orchestrator handles all precedence, conflict detection, and provenance.
- **Caching** — successful, complete pulls are cached in-process and on disk (under `<hermes_home>/cache/infisical_cache.json`) with a configurable TTL. Auth material is fingerprinted (SHA-256), never stored.
- **Never raises** — `fetch()` returns a `FetchResult` with `error` and `error_kind` on any failure. Startup continues with whatever credentials `.env` already had.
- **Subprocess safety** — uses `run_secret_cli()` with a minimal allowlisted environment. The child process never receives the full `os.environ` (which at this point holds every Hermes credential).

## The "YOLO some, gate others" pattern

Configure two Infisical environments:

- **`dev`** — no approval gate. Agents access secrets freely.
- **`prod`** — approval workflow required (Infisical dashboard → Settings → Access Controls → Access Requests → enable for prod env).

Then switch between them in `config.yaml`:

```yaml
secrets:
  infisical:
    enabled: true
    env: dev     # or: prod (approval-gated)
```

## License

MIT
