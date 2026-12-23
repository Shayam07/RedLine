"""Exploit-test synthesis, minimal repairs, and strict verification gates."""

from .exploit import synthesize_exploit_test, synthesize_exploit_tests
from .gate import evaluate_verification_gate
from .models import (
    CommandOutcome,
    ExploitTest,
    FindingState,
    GateCheck,
    GateDecision,
    RepairProposal,
    VerificationResult,
)
from .patcher import (
    PatchApplyError,
    PatchError,
    PatchRecipeError,
    apply_patch,
    build_repair_proposal,
)
from .pipeline import (
    UnsupportedFindingError,
    VerificationError,
    verify_candidate,
)

__all__ = [
    "CommandOutcome",
    "ExploitTest",
    "FindingState",
    "GateCheck",
    "GateDecision",
    "PatchApplyError",
    "PatchError",
    "PatchRecipeError",
    "RepairProposal",
    "UnsupportedFindingError",
    "VerificationError",
    "VerificationResult",
    "apply_patch",
    "build_repair_proposal",
    "evaluate_verification_gate",
    "synthesize_exploit_test",
    "synthesize_exploit_tests",
    "verify_candidate",
]

__version__ = "0.1.0"
