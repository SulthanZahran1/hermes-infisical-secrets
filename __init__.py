"""Infisical secret source plugin for Hermes Agent.

Resolves secrets from Infisical Cloud (or self-hosted Infisical) at process
startup using the `infisical` CLI. After `~/.hermes/.env` loads and before
Hermes reads credentials, this source fetches secrets from an Infisical
project/environment and returns them to the orchestrator, which applies them
to `os.environ` with proper precedence, conflict detection, and provenance.

Setup
-----

1. Install the Infisical CLI::

       npm install -g @infisical/cli

2. Log in and link a project::

       infisical login
       infisical init    # creates .infisical.json in your project dir

3. Enable in Hermes config.yaml::

       secrets:
         infisical:
           enabled: true
           env: dev
           # Optional: path to .infisical.json (default: auto-discover)
           # project_config_dir: /home/user/myproject
           # Optional: override existing .env values (default: true)
           # override_existing: true

Configuration keys
------------------

``enabled``
    Master switch (required: true).

``env``
    Infisical environment slug (e.g. ``dev``, ``prod``). Default: ``dev``.

``project_config_dir``
    Directory containing ``.infisical.json``. If empty, the source searches
    the Hermes home dir and current working directory.

``override_existing``
    Whether resolved values overwrite .env/shell values. Default: true.

``binary_path``
    Pin the infisical binary path. If empty, resolves via PATH.

``cache_ttl_seconds``
    In-process cache TTL. Default: 300. Set 0 to disable.

``timeout_seconds``
    Wall-clock budget for fetch. Default: 120 (owned by orchestrator).

Shape
-----

This source is **bulk**: it injects all secrets from the configured Infisical
project/environment. Mapped sources (like 1Password) take precedence on
contested vars.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from agent.secret_sources._cache import (
    CachedFetch,
    DiskCache,
    FetchResult,
    is_valid_env_name,
)
from agent.secret_sources.base import ErrorKind, SecretSource, run_secret_cli

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Configuration constants
# ---------------------------------------------------------------------------

_DEFAULT_ENV = "dev"
_DEFAULT_TTL = 300
_INFISICAL_RUN_TIMEOUT = 60  # seconds for `infisical secrets` calls

# Env vars the infisical CLI child needs. Minimal allowlist — never copy
# full os.environ (which at this point holds every Hermes credential).
_INFISICAL_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemRoot",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "INFISICAL_TOKEN",
    "INFISICAL_DOMAIN",
)

_DISK_CACHE_BASENAME = "infisical_cache.json"

# In-process cache keyed by (auth_fp, env, project_dir_fp, home)
_CacheKey = Tuple[str, str, str, str]
_CACHE: Dict[_CacheKey, CachedFetch] = {}


def _disk_key_str(cache_key: _CacheKey) -> str:
    auth_fp, env, _home, proj_fp = cache_key
    return f"{auth_fp}|{env}|{proj_fp}"


_DISK_CACHE: DiskCache = DiskCache(_DISK_CACHE_BASENAME, key_serializer=_disk_key_str)


# ---------------------------------------------------------------------------
# Auth fingerprinting
# ---------------------------------------------------------------------------


def _auth_fingerprint() -> str:
    """SHA-256 prefix over Infisical auth material.

    Folds in INFISICAL_TOKEN and INFISICAL_DOMAIN so switching accounts or
    instances invalidates the cache. Never logged — the raw token never
    leaves this hash.
    """
    parts: List[str] = [
        f"token={os.environ.get('INFISICAL_TOKEN', '')}",
        f"domain={os.environ.get('INFISICAL_DOMAIN', '')}",
    ]
    material = "\n".join(parts)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _project_dir_fingerprint(project_config_dir: str) -> str:
    """Fingerprint of the .infisical.json location."""
    return hashlib.sha256(
        project_config_dir.encode("utf-8")
    ).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Binary discovery
# ---------------------------------------------------------------------------


def find_infisical(binary_path: str = "") -> Optional[Path]:
    """Resolve a usable `infisical` binary, or None."""
    if binary_path:
        pinned = Path(binary_path)
        if pinned.exists() and os.access(pinned, os.X_OK):
            return pinned
        return None
    found = shutil.which("infisical")
    return Path(found) if found else None


# ---------------------------------------------------------------------------
# .infisical.json discovery
# ---------------------------------------------------------------------------


def _find_infisical_json(
    project_config_dir: str,
    home_path: Path,
) -> Optional[Path]:
    """Find .infisical.json in the given dir, home, or cwd."""
    candidates: List[Path] = []
    if project_config_dir:
        candidates.append(Path(project_config_dir) / ".infisical.json")
    candidates.append(home_path / ".infisical.json")
    candidates.append(Path.cwd() / ".infisical.json")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


# ---------------------------------------------------------------------------
# Secret resolution
# ---------------------------------------------------------------------------


def _run_infisical_secrets(
    binary: Path,
    env: str,
    project_config_dir: str,
) -> str:
    """Run `infisical secrets --env=<env>` and return JSON output.

    Raises RuntimeError on any failure.
    """
    argv: List[str] = [str(binary), "secrets", f"--env={env}", "--output=json"]
    if project_config_dir:
        argv.append(f"--project-config-dir={project_config_dir}")

    try:
        proc = run_secret_cli(
            argv,
            allow_env=_INFISICAL_ENV_ALLOWLIST,
            timeout=_INFISICAL_RUN_TIMEOUT,
        )
    except RuntimeError as exc:
        raise RuntimeError(f"failed to invoke infisical CLI: {exc}") from None

    if proc.returncode != 0:
        err = (proc.stderr or "")[:300]
        if err:
            raise RuntimeError(f"infisical secrets failed: {err}")
        raise RuntimeError(
            f"infisical secrets exited {proc.returncode}"
        )

    stdout = (proc.stdout or "").strip()
    if not stdout:
        raise RuntimeError(
            "infisical secrets returned empty output — check that the "
            "environment has secrets and .infisical.json is valid"
        )
    return stdout


def _parse_infisical_output(stdout: str) -> Tuple[Dict[str, str], List[str]]:
    """Parse `infisical secrets --format=json` output.

    Returns (secrets, warnings). The Infisical CLI JSON format is a list of
    objects with .secretKey and .secretValue fields.
    """
    warnings: List[str] = []
    secrets: Dict[str, str] = {}

    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"infisical secrets returned invalid JSON: {exc}"
        ) from None

    if not isinstance(data, list):
        raise RuntimeError(
            f"infisical secrets returned unexpected JSON type "
            f"{type(data).__name__} (expected list)"
        )

    for entry in data:
        if not isinstance(entry, dict):
            continue
        key = entry.get("secretKey") or entry.get("key") or ""
        value = entry.get("secretValue") or entry.get("value") or ""
        if not key:
            continue
        key = str(key)
        value = str(value)
        if not is_valid_env_name(key):
            warnings.append(f"Skipping {key!r}: not a valid env-var name")
            continue
        if not value.strip():
            warnings.append(f"Skipping {key!r}: empty value from Infisical")
            continue
        secrets[key] = value

    return secrets, warnings


# ---------------------------------------------------------------------------
# Public fetch
# ---------------------------------------------------------------------------


def fetch_infisical_secrets(
    *,
    env: str = _DEFAULT_ENV,
    project_config_dir: str = "",
    binary: Optional[Path] = None,
    binary_path: str = "",
    use_cache: bool = True,
    cache_ttl_seconds: float = _DEFAULT_TTL,
    home_path: Optional[Path] = None,
) -> Tuple[Dict[str, str], List[str]]:
    """Fetch all secrets from an Infisical environment.

    Returns (secrets, warnings). Raises RuntimeError only when the binary
    is missing or the CLI fails hard — per-secret issues are warnings.
    """
    if binary is None:
        binary = find_infisical(binary_path)
    if binary is None:
        raise RuntimeError(
            "infisical CLI not found. Install it with "
            "`npm install -g @infisical/cli` or set "
            "secrets.infisical.binary_path."
        )

    # Resolve .infisical.json location for the cache key
    resolved_config_dir = project_config_dir
    if not resolved_config_dir and home_path is not None:
        config_file = _find_infisical_json("", home_path)
        if config_file:
            resolved_config_dir = str(config_file.parent)

    cache_key: _CacheKey = (
        _auth_fingerprint(),
        env,
        str(home_path) if home_path is not None else "",
        _project_dir_fingerprint(resolved_config_dir),
    )

    if use_cache:
        cached = _CACHE.get(cache_key)
        if cached and cached.is_fresh(cache_ttl_seconds):
            return dict(cached.secrets), []
        disk_cached = _DISK_CACHE.read(cache_key, cache_ttl_seconds, home_path)
        if disk_cached is not None:
            _CACHE[cache_key] = disk_cached
            return dict(disk_cached.secrets), []

    stdout = _run_infisical_secrets(binary, env, project_config_dir)
    secrets, warnings = _parse_infisical_output(stdout)

    # Only cache complete, error-free pulls
    if use_cache and secrets:
        entry = CachedFetch(secrets=dict(secrets), fetched_at=time.time())
        _CACHE[cache_key] = entry
        _DISK_CACHE.write(cache_key, entry, cache_ttl_seconds, home_path)

    return secrets, warnings


# ---------------------------------------------------------------------------
# SecretSource adapter
# ---------------------------------------------------------------------------


def _classify_infisical_error(message: str) -> ErrorKind:
    """Best-effort mapping of infisical CLI failure text onto the taxonomy."""
    lowered = message.lower()
    if "timed out" in lowered or "timeout" in lowered:
        return ErrorKind.TIMEOUT
    if "not found" in lowered and ("path" in lowered or "binary" in lowered):
        return ErrorKind.BINARY_MISSING
    if "failed to invoke" in lowered:
        return ErrorKind.BINARY_MISSING
    if any(tok in lowered for tok in ("unauthorized", "401", "403", "auth")):
        return ErrorKind.AUTH_FAILED
    if any(tok in lowered for tok in ("expired", "token")):
        return ErrorKind.AUTH_EXPIRED
    if any(tok in lowered for tok in ("network", "connection", "dns", "resolve")):
        return ErrorKind.NETWORK
    if "empty" in lowered:
        return ErrorKind.EMPTY_VALUE
    return ErrorKind.INTERNAL


class InfisicalSource(SecretSource):
    """Infisical as a registered secret source.

    Bulk source: injects all secrets from the configured Infisical
    project/environment. Mapped sources (1Password op:// bindings) take
    precedence on contested vars.
    """

    name = "infisical"
    label = "Infisical"
    shape = "bulk"
    # No scheme — bulk sources don't own a URI scheme

    def override_existing(self, cfg: dict) -> bool:
        return bool(isinstance(cfg, dict) and cfg.get("override_existing", True))

    def protected_env_vars(self, cfg: dict) -> frozenset[str]:
        # Protect the bootstrap token so a secret named INFISICAL_TOKEN
        # can't clobber the credential used to reach the vault.
        return frozenset({"INFISICAL_TOKEN"})

    def config_schema(self) -> dict:
        return {
            "enabled": {"description": "Master switch", "default": False},
            "env": {
                "description": "Infisical environment slug (dev, prod, ...)",
                "default": _DEFAULT_ENV,
            },
            "project_config_dir": {
                "description": "Directory containing .infisical.json (empty = auto-discover)",
                "default": "",
            },
            "binary_path": {
                "description": "Pin the infisical binary (empty = resolve via PATH)",
                "default": "",
            },
            "cache_ttl_seconds": {
                "description": "In-process cache TTL; 0 disables",
                "default": _DEFAULT_TTL,
            },
            "override_existing": {
                "description": "Resolved values overwrite .env/shell values",
                "default": True,
            },
        }

    def fetch(self, cfg: dict, home_path: Path) -> FetchResult:
        cfg = cfg if isinstance(cfg, dict) else {}
        result = FetchResult()

        env = str(cfg.get("env") or _DEFAULT_ENV)
        binary_path = str(cfg.get("binary_path") or "")
        project_config_dir = str(cfg.get("project_config_dir") or "")

        try:
            ttl = float(cfg.get("cache_ttl_seconds", _DEFAULT_TTL))
        except (TypeError, ValueError):
            ttl = float(_DEFAULT_TTL)

        # Check binary
        binary = find_infisical(binary_path)
        result.binary_path = binary
        if binary is None:
            if binary_path:
                result.error = (
                    f"secrets.infisical.binary_path ({binary_path!r}) is "
                    "not an executable infisical binary."
                )
            else:
                result.error = (
                    "secrets.infisical.enabled is true but the infisical CLI "
                    "was not found on PATH. Install it with "
                    "`npm install -g @infisical/cli` or set "
                    "secrets.infisical.binary_path."
                )
            result.error_kind = ErrorKind.BINARY_MISSING
            return result

        # Check .infisical.json exists
        config_file = _find_infisical_json(project_config_dir, home_path)
        if config_file is None:
            result.error = (
                "secrets.infisical.enabled is true but no .infisical.json found. "
                "Run `infisical login` and `infisical init` to connect a project."
            )
            result.error_kind = ErrorKind.NOT_CONFIGURED
            return result

        # Fetch
        try:
            secrets, fetch_warnings = fetch_infisical_secrets(
                env=env,
                project_config_dir=project_config_dir,
                binary=binary,
                cache_ttl_seconds=ttl,
                home_path=home_path,
            )
        except RuntimeError as exc:
            result.error = str(exc)
            result.error_kind = _classify_infisical_error(str(exc))
            return result

        result.secrets = secrets
        result.warnings.extend(fetch_warnings)
        return result

    def remediation(self, kind, cfg: dict) -> str:
        if kind == ErrorKind.NOT_CONFIGURED:
            return (
                "Run `infisical login` to authenticate, then `infisical init` "
                "to link a project (creates .infisical.json)."
            )
        if kind == ErrorKind.BINARY_MISSING:
            return (
                "Install the Infisical CLI: `npm install -g @infisical/cli` "
                "or set secrets.infisical.binary_path."
            )
        if kind in (ErrorKind.AUTH_FAILED, ErrorKind.AUTH_EXPIRED):
            return "Run `infisical login` to re-authenticate."
        return super().remediation(kind, cfg)


# ---------------------------------------------------------------------------
# Cache management
# ---------------------------------------------------------------------------


def clear_caches(home_path: Optional[Path] = None) -> None:
    """Drop in-process AND disk caches."""
    _CACHE.clear()
    _DISK_CACHE.clear(home_path)


# ---------------------------------------------------------------------------
# Plugin registration
# ---------------------------------------------------------------------------


def register(ctx) -> None:
    ctx.register_secret_source(InfisicalSource())
