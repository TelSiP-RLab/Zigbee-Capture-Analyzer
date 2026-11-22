"""zbsec — shared passive-analysis engine for the Zigbee commissioning-security tools.

The crypto, capture parsing, recovery logic and the offline CLI live in `zbsec.engine`.
Both applications (apps/offline, apps/online) import from here, so there is a single
source of truth for the cryptography.
"""
from . import engine  # noqa: F401
__all__ = ["engine"]
__version__ = "1.0.2"
