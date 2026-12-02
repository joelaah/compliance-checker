"""PatchGate: Bounded, stateful LangGraph remediation agent for ComplianceShield."""

from pathlib import Path

try:
    from dotenv import load_dotenv

    load_dotenv(dotenv_path=Path(__file__).resolve().parent.parent / ".env", override=False)
except Exception:
    pass

__version__ = "0.1.0"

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
