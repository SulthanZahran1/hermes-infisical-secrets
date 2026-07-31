"""Conformance tests for the Infisical secret source.

Subclasses the Hermes conformance kit to validate contract compliance:
never-raises on malformed config, machine-readable error kinds, disabled
by default, positive timeouts, valid protected-var names, and a full
apply_all() round trip.

Run with: pytest tests/test_conformance.py -v
"""

import sys
from pathlib import Path

import pytest

# Make the plugin importable when run from the repo root
sys.path.insert(0, str(Path(__file__).parent.parent))

from __init__ import InfisicalSource  # noqa: E402

# Try to import the conformance kit from the Hermes source tree.
# If Hermes isn't installed, skip — these tests need the framework.
try:
    from tests.secret_sources.conformance import SecretSourceConformance
except ImportError:
    pytest.skip(
        "Hermes conformance kit not found — run from within the Hermes repo "
        "or install Hermes first.",
        allow_module_level=True,
    )


class TestInfisicalConformance(SecretSourceConformance):
    @pytest.fixture
    def source(self):
        return InfisicalSource()
