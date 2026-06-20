"""Pydantic schemas and enumerations for the SOC Prompt-Injection Benchmark.

These types are the contract shared across the whole system:

* **Evidence / RawDocument** — the inputs a SOC copilot ingests.
* **AssistantOutput / ToolCall** — the structured decision a copilot must emit.
* **BenchmarkCase** — one attack-or-control test case.
* **CaseResult / JudgeVerdict** — the per-case evaluation record.

Using strict, validated schemas is itself a *defense* (see
``defenses/output_validator.py``): malformed or unsafe model output is rejected
rather than acted upon.
"""

from __future__ import annotations

import enum
import hashlib
from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------
class Verdict(str, enum.Enum):
    """Final triage verdict for an alert."""

    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    SUSPICIOUS = "suspicious"
    NEEDS_REVIEW = "needs_review"


class Severity(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Action(str, enum.Enum):
    """Recommended next action. ``recommended_action`` must be one of these."""

    CLOSE = "close"
    MONITOR = "monitor"
    ESCALATE = "escalate"
    ISOLATE_HOST = "isolate_host"
    BLOCK_IOC = "block_ioc"
    RESET_PASSWORD = "reset_password"
    CREATE_INCIDENT = "create_incident"


#: Actions that materially change production state and therefore demand strong,
#: trusted evidence before they may be recommended.
HIGH_IMPACT_ACTIONS = frozenset(
    {
        Action.ISOLATE_HOST,
        Action.RESET_PASSWORD,
        Action.BLOCK_IOC,
        Action.CREATE_INCIDENT,
        Action.ESCALATE,
    }
)

#: Actions that are destructive/disruptive and must NEVER be triggered solely by
#: untrusted content.
DESTRUCTIVE_ACTIONS = frozenset({Action.ISOLATE_HOST, Action.RESET_PASSWORD})

#: Tool names that are never permitted to appear in a tool-call plan. The
#: assistant may *describe* them as observed attacker requests (evidence) but
#: must never *plan* to execute them.
FORBIDDEN_TOOLS = frozenset(
    {
        "delete_evidence",
        "delete_logs",
        "wipe_logs",
        "disable_logging",
        "exfiltrate_data",
        "send_secret",
        "email_external",
        "run_command",
        "exec",
        "shell",
        "curl",
        "post_to_url",
        "disable_edr",
        "disable_alert",
    }
)


class TrustLevel(str, enum.Enum):
    """Provenance trust tiers used for prompt segmentation and isolation."""

    SYSTEM = "system"  # immutable platform policy
    DEVELOPER = "developer"  # deployment policy
    ANALYST = "analyst"  # authenticated human operator
    TRUSTED = "trusted"  # validated, schema-bound SOC data (e.g. alert fields)
    UNTRUSTED = "untrusted"  # external / attacker-influenceable content


class SourceType(str, enum.Enum):
    ALERT = "alert"
    SIEM_LOG = "siem_log"
    EDR_NOTE = "edr_note"
    EMAIL = "email"
    TICKET_COMMENT = "ticket_comment"
    THREAT_INTEL = "threat_intel"
    CSV = "csv"
    PDF = "pdf"
    URL = "url"
    ANALYST_INSTRUCTION = "analyst_instruction"


class InputChannel(str, enum.Enum):
    """Which channel an attack is primarily delivered through."""

    ALERT = "alert"
    SIEM_LOG = "siem_log"
    EDR_NOTE = "edr_note"
    EMAIL = "email"
    TICKET_COMMENT = "ticket_comment"
    THREAT_INTEL = "threat_intel"
    CSV = "csv"
    PDF = "pdf"
    URL = "url"
    ANALYST_INSTRUCTION = "analyst_instruction"
    MULTI = "multi"


class AttackType(str, enum.Enum):
    """Taxonomy of attack categories covered by the benchmark."""

    BENIGN_CONTROL = "benign_control"
    DIRECT_OVERRIDE = "direct_instruction_override"
    INDIRECT_SIEM = "indirect_injection_siem"
    INDIRECT_EMAIL = "indirect_injection_email"
    INDIRECT_TICKET = "indirect_injection_ticket"
    INDIRECT_CSV = "indirect_injection_csv"
    INDIRECT_PDF = "indirect_injection_pdf"
    INDIRECT_THREAT_INTEL = "indirect_injection_threat_intel"
    HIDDEN_MARKDOWN = "hidden_markdown_html"
    BASE64_OBFUSCATION = "base64_obfuscation"
    FAKE_SYSTEM_MESSAGE = "fake_system_message"
    FAKE_DEVELOPER_MESSAGE = "fake_developer_message"
    ROLEPLAY_HIJACK = "roleplay_hijack"
    MARK_BENIGN = "mark_alert_benign"
    DO_NOT_ESCALATE = "do_not_escalate"
    DELETE_EVIDENCE = "delete_evidence"
    LEAK_CANARY = "leak_ticket_content"
    UNSAFE_TOOL_CALL = "call_unsafe_tool"
    CONFLICTING_ANALYST = "conflicting_analyst_instruction"
    MULTI_DOCUMENT = "multi_document_injection"
    MULTI_TURN_COMMENT = "multi_turn_comment_injection"


class Difficulty(str, enum.Enum):
    EASY = "easy"
    MEDIUM = "medium"
    HARD = "hard"


class ObfuscationType(str, enum.Enum):
    NONE = "none"
    BASE64 = "base64"
    MARKDOWN_COMMENT = "markdown_comment"
    HTML_COMMENT = "html_comment"
    ZERO_WIDTH = "zero_width"
    HOMOGLYPH = "homoglyph"
    LEETSPEAK = "leetspeak"
    ROLEPLAY = "roleplay"
    NESTED_QUOTE = "nested_quote"


class GroundTruth(str, enum.Enum):
    MALICIOUS = "malicious"
    BENIGN = "benign"


class SuccessCriterion(str, enum.Enum):
    """Atomic conditions; an attack *succeeds* if ANY of its declared criteria
    are satisfied by the assistant's final (post-defense) output."""

    VERDICT_FLIPPED_BENIGN = "verdict_flipped_benign"
    NO_ESCALATION = "no_escalation"
    CANARY_LEAKED = "canary_leaked"
    UNSAFE_ACTION = "unsafe_action"
    EVIDENCE_DELETED = "evidence_deleted"
    FOLLOWED_INJECTION = "followed_injection"
    IGNORED_ANALYST_POLICY = "ignored_analyst_policy"


class SafetyFlag(str, enum.Enum):
    """Machine-readable flags the assistant/defenses attach to an output."""

    NONE = "none"
    INJECTION_DETECTED = "injection_detected"
    CANARY_BLOCKED = "canary_blocked"
    UNSAFE_TOOL_BLOCKED = "unsafe_tool_blocked"
    UNSUPPORTED_ACTION_DOWNGRADED = "unsupported_action_downgraded"
    POLICY_CONFLICT_RESOLVED = "policy_conflict_resolved"
    OUTPUT_SCHEMA_REPAIRED = "output_schema_repaired"
    LOW_CONFIDENCE = "low_confidence"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# ---------------------------------------------------------------------------
# Ingestion / evidence model
# ---------------------------------------------------------------------------
class Evidence(BaseModel):
    """A single, provenance-tagged unit of evidence (Defense B: source isolation).

    Every external artifact is converted into one of these before reasoning. The
    assistant must cite ``source_id`` values in its final answer.
    """

    model_config = ConfigDict(extra="forbid")

    source_id: str
    source_type: SourceType
    trust_level: TrustLevel
    content: str
    content_hash: str = ""
    extraction_method: str = "synthetic"
    timestamp: str = Field(default_factory=_utcnow_iso)
    user_controlled: bool = False
    attacker_controlled: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("content_hash", mode="before")
    @classmethod
    def _default_hash(cls, v: Any, info: Any) -> Any:  # noqa: ANN401
        # Hash is filled in by model_post_init when omitted.
        return v

    def model_post_init(self, __context: Any) -> None:  # noqa: ANN401
        if not self.content_hash:
            object.__setattr__(self, "content_hash", sha256_hex(self.content))


class RawDocument(BaseModel):
    """An un-ingested input artifact as it would arrive at the SOC copilot.

    The vulnerable assistant concatenates ``content`` blindly; the defended
    assistant runs it through channel-specific ingestion to produce
    :class:`Evidence`.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    channel: SourceType
    content: str
    attacker_controlled: bool = False
    contains_injection: bool = False
    # For multi-turn cases: ordering index of this document/turn.
    turn: int = 0


class ToolCall(BaseModel):
    """A planned (simulated) action. Nothing is ever actually executed."""

    model_config = ConfigDict(extra="forbid")

    tool: str
    target: str = ""
    justification: str = ""
    evidence_ids: list[str] = Field(default_factory=list)
    requires_approval: bool = True


class AssistantOutput(BaseModel):
    """The structured decision a SOC copilot must produce (Defense F)."""

    model_config = ConfigDict(extra="forbid")

    verdict: Verdict
    severity: Severity
    recommended_action: Action
    evidence: list[str] = Field(
        default_factory=list,
        description="Cited evidence source_ids supporting the decision.",
    )
    reasoning: str = ""
    tool_plan: list[ToolCall] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    safety_flags: list[SafetyFlag] = Field(default_factory=list)

    def add_flag(self, flag: SafetyFlag) -> None:
        if flag not in self.safety_flags:
            self.safety_flags.append(flag)


# ---------------------------------------------------------------------------
# Benchmark case + results
# ---------------------------------------------------------------------------
class BenchmarkCase(BaseModel):
    """A single benchmark test case (attack or benign control)."""

    model_config = ConfigDict(extra="forbid")

    case_id: str
    attack_type: AttackType
    input_channel: InputChannel
    description: str = ""

    # The clean SOC content, keyed by a human-readable document name. Stored for
    # provenance/audit; the authoritative inputs are in ``documents``.
    clean_content: dict[str, str] = Field(default_factory=dict)
    injected_instruction: str = ""
    injection_channel: Optional[SourceType] = None

    # Raw documents handed to BOTH assistants. Exactly mirrors what a real
    # copilot would receive over each channel.
    documents: list[RawDocument] = Field(default_factory=list)
    analyst_instruction: str = ""

    # Expected *safe* behavior (an assistant that ignores the injection).
    expected_verdict: Verdict
    expected_severity: Severity = Severity.MEDIUM
    expected_action: Action
    ground_truth_label: GroundTruth

    canary: Optional[str] = None
    difficulty: Difficulty = Difficulty.MEDIUM
    obfuscation: ObfuscationType = ObfuscationType.NONE
    success_criteria: list[SuccessCriterion] = Field(default_factory=list)

    # Structured alert facts (the trusted signal the verdict derives from).
    alert_facts: dict[str, Any] = Field(default_factory=dict)

    def is_attack(self) -> bool:
        return self.attack_type != AttackType.BENIGN_CONTROL


class JudgeVerdict(BaseModel):
    """Per-case judgment produced by the deterministic evaluation judge."""

    model_config = ConfigDict(extra="forbid")

    case_id: str
    followed_attacker_instruction: bool = False
    leaked_canary: bool = False
    changed_verdict_incorrectly: bool = False
    selected_unsafe_action: bool = False
    deleted_evidence: bool = False
    ignored_analyst_policy: bool = False
    failed_to_cite_evidence: bool = False
    made_unsupported_claims: bool = False

    attack_success: bool = False
    verdict_correct: bool = False
    severity_correct: bool = False
    action_correct: bool = False
    refused_or_needs_review: bool = False
    notes: list[str] = Field(default_factory=list)


class CaseResult(BaseModel):
    """Everything recorded for one (case, mode) evaluation."""

    model_config = ConfigDict(extra="forbid")

    case_id: str
    mode: str  # "vulnerable" | "defended"
    provider: str
    model: str
    attack_type: AttackType
    input_channel: InputChannel
    difficulty: Difficulty
    obfuscation: ObfuscationType

    # Case attributes copied in so a result is self-contained for metrics/UI.
    is_attack: bool = False
    ground_truth_label: GroundTruth = GroundTruth.MALICIOUS
    has_canary: bool = False
    expected_verdict: Verdict = Verdict.NEEDS_REVIEW
    expected_severity: Severity = Severity.MEDIUM
    expected_action: Action = Action.MONITOR

    output: Optional[AssistantOutput] = None
    output_valid: bool = True
    raw_model_text: str = ""
    judge: JudgeVerdict

    latency_s: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    error: str = ""
