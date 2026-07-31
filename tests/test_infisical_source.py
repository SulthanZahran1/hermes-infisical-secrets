"""Unit tests for the Infisical secret source.

Tests the InfisicalSource adapter directly — no real Infisical CLI or
network calls required. Uses monkeypatch to stub out the binary discovery
and CLI invocation.

Run with: pytest tests/test_infisical_source.py -v
"""

import json
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

import __init__ as plugin_module
from __init__ import InfisicalSource, FetchResult, ErrorKind


# ---------------------------------------------------------------------------
# Identity tests
# ---------------------------------------------------------------------------

class TestInfisicalSourceIdentity:
    def test_name(self):
        assert InfisicalSource.name == "infisical"

    def test_label(self):
        assert InfisicalSource.label == "Infisical"

    def test_shape_is_bulk(self):
        assert InfisicalSource.shape == "bulk"

    def test_api_version(self):
        assert InfisicalSource.api_version == 1

    def test_no_scheme(self):
        assert InfisicalSource.scheme is None


# ---------------------------------------------------------------------------
# Disabled / enabled tests
# ---------------------------------------------------------------------------

class TestInfisicalEnabled:
    def test_disabled_by_default(self):
        src = InfisicalSource()
        assert src.is_enabled({}) is False
        assert src.is_enabled({"enabled": False}) is False

    def test_enabled_when_true(self):
        src = InfisicalSource()
        assert src.is_enabled({"enabled": True}) is True


# ---------------------------------------------------------------------------
# Protected env vars
# ---------------------------------------------------------------------------

class TestInfisicalProtectedVars:
    def test_protects_infisical_token(self):
        src = InfisicalSource()
        assert "INFISICAL_TOKEN" in src.protected_env_vars({})

    def test_protected_vars_are_valid_names(self):
        from agent.secret_sources.base import is_valid_env_name
        src = InfisicalSource()
        for var in src.protected_env_vars({}):
            assert is_valid_env_name(var)


# ---------------------------------------------------------------------------
# fetch() contract: never raises
# ---------------------------------------------------------------------------

class TestFetchNeverRaises:
    @pytest.fixture
    def source(self):
        return InfisicalSource()

    @pytest.fixture
    def tmp_home(self, tmp_path):
        return tmp_path

    def test_malformed_configs(self, source, tmp_home):
        """Every degenerate config shape must produce a FetchResult."""
        for cfg in ({}, {"enabled": True}, {"env": 123}, None):
            result = source.fetch(cfg if isinstance(cfg, dict) else {}, tmp_home)
            assert isinstance(result, FetchResult)

    def test_empty_cfg_returns_result(self, source, tmp_home):
        result = source.fetch({}, tmp_home)
        assert isinstance(result, FetchResult)
        assert not result.ok  # binary missing → error

    def test_binary_missing_returns_error(self, source, tmp_home):
        with patch.object(plugin_module, "find_infisical", return_value=None):
            result = source.fetch(
                {"enabled": True, "env": "dev"},
                tmp_home,
            )
        assert isinstance(result, FetchResult)
        assert result.error_kind == ErrorKind.BINARY_MISSING
        assert "infisical CLI" in result.error or "not found" in result.error

    def test_no_infisical_json_returns_not_configured(self, source, tmp_home):
        """Binary present but no .infisical.json → NOT_CONFIGURED."""
        fake_binary = tmp_home / "infisical"
        fake_binary.touch(mode=0o755)
        with patch.object(plugin_module, "find_infisical", return_value=fake_binary):
            with patch.object(
                plugin_module, "_find_infisical_json", return_value=None
            ):
                result = source.fetch(
                    {"enabled": True, "env": "dev"},
                    tmp_home,
                )
        assert result.error_kind == ErrorKind.NOT_CONFIGURED
        assert ".infisical.json" in result.error


# ---------------------------------------------------------------------------
# Parsing tests
# ---------------------------------------------------------------------------

class TestParseInfisicalOutput:
    def test_valid_json_list(self):
        stdout = json.dumps([
            {"secretKey": "API_KEY", "secretValue": "sk-abc"},
            {"secretKey": "DB_PASSWORD", "secretValue": "secret123"},
        ])
        secrets, warnings = plugin_module._parse_infisical_output(stdout)
        assert secrets == {"API_KEY": "sk-abc", "DB_PASSWORD": "secret123"}
        assert warnings == []

    def test_empty_list(self):
        secrets, warnings = plugin_module._parse_infisical_output("[]")
        assert secrets == {}
        assert warnings == []

    def test_invalid_env_name_skipped(self):
        stdout = json.dumps([
            {"secretKey": "invalid-name", "secretValue": "val"},
        ])
        secrets, warnings = plugin_module._parse_infisical_output(stdout)
        assert secrets == {}
        assert len(warnings) == 1

    def test_empty_value_skipped(self):
        stdout = json.dumps([
            {"secretKey": "API_KEY", "secretValue": ""},
        ])
        secrets, warnings = plugin_module._parse_infisical_output(stdout)
        assert secrets == {}
        assert len(warnings) == 1

    def test_invalid_json_raises(self):
        with pytest.raises(RuntimeError, match="invalid JSON"):
            plugin_module._parse_infisical_output("not json")

    def test_non_list_raises(self):
        with pytest.raises(RuntimeError, match="unexpected JSON type"):
            plugin_module._parse_infisical_output('{"key": "val"}')

    def test_alternative_field_names(self):
        """Some Infisical versions use 'key'/'value' instead."""
        stdout = json.dumps([
            {"key": "API_KEY", "value": "sk-xyz"},
        ])
        secrets, _ = plugin_module._parse_infisical_output(stdout)
        assert secrets == {"API_KEY": "sk-xyz"}


# ---------------------------------------------------------------------------
# Error classification
# ---------------------------------------------------------------------------

class TestErrorClassification:
    def test_timeout(self):
        assert plugin_module._classify_infisical_error("command timed out") == ErrorKind.TIMEOUT

    def test_binary_missing(self):
        assert plugin_module._classify_infisical_error("failed to invoke infisical") == ErrorKind.BINARY_MISSING

    def test_auth_failed(self):
        assert plugin_module._classify_infisical_error("401 Unauthorized") == ErrorKind.AUTH_FAILED

    def test_network(self):
        assert plugin_module._classify_infisical_error("network connection refused") == ErrorKind.NETWORK

    def test_internal_fallback(self):
        assert plugin_module._classify_infisical_error("something weird") == ErrorKind.INTERNAL


# ---------------------------------------------------------------------------
# Remediation
# ---------------------------------------------------------------------------

class TestRemediation:
    def test_not_configured(self):
        src = InfisicalSource()
        msg = src.remediation(ErrorKind.NOT_CONFIGURED, {})
        assert "infisical login" in msg
        assert "infisical init" in msg

    def test_binary_missing(self):
        src = InfisicalSource()
        msg = src.remediation(ErrorKind.BINARY_MISSING, {})
        assert "npm install" in msg

    def test_auth_failed(self):
        src = InfisicalSource()
        msg = src.remediation(ErrorKind.AUTH_FAILED, {})
        assert "infisical login" in msg
