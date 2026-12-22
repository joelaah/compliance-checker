"""PatchGate: Bounded, stateful LangGraph remediation agent for ComplianceShield."""

import logging
from pathlib import Path

from patchgate.schemas import (
    ApplyReq,
    ApplyRes,
    FileEdit,
    FindingInput,
    PatchAttemptDigest,
    PatchGateState,
    PatchProposal,
    PolicyChunkItem,
    PolicyReq,
    PolicyRes,
    PRReq,
    PRRes,
    ReviewBundle,
    ScanReq,
    ScanRes,
    SliceReq,
    SliceRes,
    TestReq,
    TestRes,
)

__version__ = "0.1.0"

_logger = logging.getLogger(__name__)
try:
    from dotenv import load_dotenv

    load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env", override=False)
except (ImportError, OSError) as exc:
    _logger.debug("Optional .env loading skipped: %s", exc)

__all__ = [
    "ApplyReq",
    "ApplyRes",
    "FileEdit",
    "FindingInput",
    "PatchAttemptDigest",
    "PatchGateState",
    "PatchProposal",
    "PolicyChunkItem",
    "PolicyReq",
    "PolicyRes",
    "PRReq",
    "PRRes",
    "ReviewBundle",
    "ScanReq",
    "ScanRes",
    "SliceReq",
    "SliceRes",
    "TestReq",
    "TestRes",
]
