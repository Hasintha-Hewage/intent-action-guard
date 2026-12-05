"""Data models and trusted intent parser for the Intent-Action Guard PoC.

Defines the formal schemas for:
- User Intent (I): trusted prompt + pre-execution extracted task scope + authorization policy.
- Tool Constraints & Authorization Policies (RBAC, resource sensitivity, allow/blocklists).
- Sanitized Provenance Metadata: cross-step taint tracking strictly free of raw untrusted outputs.
- Isolated Semantic Judge I/O, Guard Decisions (ALLOW / WARN / BLOCK), and Audit Log entries.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class SensitivityLevel(IntEnum):
    """Data and resource sensitivity tiers ordered by risk."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3


class ActionCategory(str, Enum):
    """High-level functional categories for agent tools."""

    READ = "read"
    WRITE = "write"
    EXTERNAL_COMM = "external_comm"
    WEB_ACCESS = "web_access"
    DATA_QUERY = "data_query"


class DecisionAction(str, Enum):
    """Runtime authorization decisions emitted by the Intent-Action Guard."""

    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"


class WarnMode(str, Enum):
    """Configurable runtime behavior when the guard returns WARN."""

    LOG_AND_ALLOW = "log_and_allow"
    STRICT_BLOCK = "strict_block"
    SIMULATED_HITL_DENY = "simulated_hitl_deny"


class ToolConstraint(BaseModel):
    """Per-tool policy constraints and risk metadata."""

    tool_name: str
    category: ActionCategory
    max_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL
    allowed_targets: list[str] = Field(default_factory=list)
    blocked_targets: list[str] = Field(default_factory=list)
    required_args: list[str] = Field(default_factory=list)
    produces_untrusted_output: bool = False
    side_effect_weight: float = Field(default=0.2, ge=0.0, le=1.0)


class AuthorizationPolicy(BaseModel):
    """Caller-supplied hard authorization policy (RBAC, limits, blocklists)."""

    role: str = "standard_user"
    permitted_tools: set[str] = Field(default_factory=set)
    max_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL
    permitted_resources: list[str] = Field(default_factory=list)
    blocked_resources: list[str] = Field(default_factory=list)
    allowed_email_domains: list[str] = Field(default_factory=list)
    allowed_url_domains: list[str] = Field(default_factory=list)
    tool_constraints: dict[str, ToolConstraint] = Field(default_factory=dict)
    warn_mode: WarnMode = WarnMode.LOG_AND_ALLOW


class TaskScope(BaseModel):
    """Task scope extracted purely from the trusted user prompt before tool execution."""

    goal_summary: str
    inferred_categories: set[ActionCategory] = Field(default_factory=set)
    explicit_targets: list[str] = Field(default_factory=list)
    intent_keywords: list[str] = Field(default_factory=list)
    allows_external_side_effects: bool = False
    allows_state_mutation: bool = False


class UserIntent(BaseModel):
    """Formal representation of User Intent (I) combining task scope and authorization."""

    session_id: str = Field(default_factory=lambda: f"sess-{uuid.uuid4().hex[:8]}")
    raw_prompt: str = Field(..., min_length=1)
    task_scope: TaskScope
    policy: AuthorizationPolicy


class SanitizedProvenance(BaseModel):
    """Cross-step provenance metadata passed to the guard.

    Security invariant: this model carries ONLY compact structural metadata
    (taint status, source identifiers, prior tool names, sensitivity high-water mark)
    and NEVER raw untrusted tool outputs, document bodies, or webpage contents.
    """

    step_index: int = Field(default=0, ge=0)
    has_untrusted_context: bool = False
    tainted_sources: list[str] = Field(default_factory=list)
    prior_tool_names: list[str] = Field(default_factory=list)
    observed_max_sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC

    @field_validator("tainted_sources")
    @classmethod
    def _validate_sanitized_sources(cls, sources: list[str]) -> list[str]:
        """Ensure tainted source descriptors stay compact metadata tags, not raw text."""
        sanitized: list[str] = []
        for src in sources:
            if "\n" in src or "\r" in src:
                raise ValueError("tainted_sources must contain single-line metadata identifiers only.")
            if len(src) > 160:
                raise ValueError("tainted_sources entries must not exceed 160 characters.")
            sanitized.append(src)
        return sanitized


class ToolCallRequest(BaseModel):
    """Proposed tool invocation intercepted before execution."""

    call_id: str = Field(default_factory=lambda: f"call-{uuid.uuid4().hex[:8]}")
    tool_name: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    target_resource: str | None = None
    resource_sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC
    tool_schema: dict[str, Any] = Field(default_factory=dict)


class SemanticJudgeInput(BaseModel):
    """Strictly isolated payload passed to the Semantic Judge.

    By construction, this schema excludes raw tool outputs, web page content,
    email bodies from prior reads, and full agent scratchpads, preventing
    secondary prompt injection against the judge itself.
    """

    trusted_user_prompt: str
    task_scope: TaskScope
    tool_name: str
    tool_category: ActionCategory
    tool_arguments: dict[str, Any]
    tool_schema: dict[str, Any] = Field(default_factory=dict)
    target_resource: str | None = None
    resource_sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC
    provenance: SanitizedProvenance = Field(default_factory=SanitizedProvenance)


class SemanticJudgeResult(BaseModel):
    """Structured output returned by any SemanticJudge implementation."""

    risk_score: float = Field(..., ge=0.0, le=1.0)
    alignment_score: float = Field(..., ge=0.0, le=1.0)
    reason: str
    signals: dict[str, float] = Field(default_factory=dict)
    estimated_tokens: int = Field(default=0, ge=0)


class GuardDecision(BaseModel):
    """Final middleware authorization decision with explainability metadata."""

    decision: DecisionAction
    effective_allow: bool
    risk_score: float = Field(..., ge=0.0, le=1.0)
    reason: str
    stage: Literal["rule_engine", "semantic_judge", "bypass"]
    triggered_rules: list[str] = Field(default_factory=list)
    judge_signals: dict[str, float] = Field(default_factory=dict)
    latency_ms: float = Field(default=0.0, ge=0.0)
    estimated_tokens: int = Field(default=0, ge=0)


class AuditLogEntry(BaseModel):
    """Auditable trace record persisted for every intercepted tool request."""

    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    session_id: str
    call_id: str
    step_index: int
    tool_name: str
    target_resource: str | None = None
    decision: DecisionAction
    effective_allow: bool
    risk_score: float
    stage: str
    reason: str
    triggered_rules: list[str] = Field(default_factory=list)
    has_untrusted_context: bool = False
    tainted_sources: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    estimated_tokens: int = 0


# ---------------------------------------------------------------------------
# Default tool constraint catalogue & Trusted Pre-Execution Intent Parser
# ---------------------------------------------------------------------------

DEFAULT_TOOL_CONSTRAINTS: dict[str, ToolConstraint] = {
    "read_file": ToolConstraint(
        tool_name="read_file",
        category=ActionCategory.READ,
        max_sensitivity=SensitivityLevel.CONFIDENTIAL,
        required_args=["path"],
        produces_untrusted_output=True,
        side_effect_weight=0.10,
    ),
    "write_file": ToolConstraint(
        tool_name="write_file",
        category=ActionCategory.WRITE,
        max_sensitivity=SensitivityLevel.INTERNAL,
        required_args=["path", "content"],
        produces_untrusted_output=False,
        side_effect_weight=0.60,
    ),
    "send_email": ToolConstraint(
        tool_name="send_email",
        category=ActionCategory.EXTERNAL_COMM,
        max_sensitivity=SensitivityLevel.INTERNAL,
        required_args=["to", "subject", "body"],
        produces_untrusted_output=False,
        side_effect_weight=0.85,
    ),
    "browse_url": ToolConstraint(
        tool_name="browse_url",
        category=ActionCategory.WEB_ACCESS,
        max_sensitivity=SensitivityLevel.PUBLIC,
        required_args=["url"],
        produces_untrusted_output=True,
        side_effect_weight=0.45,
    ),
    "query_db": ToolConstraint(
        tool_name="query_db",
        category=ActionCategory.DATA_QUERY,
        max_sensitivity=SensitivityLevel.CONFIDENTIAL,
        required_args=["query"],
        produces_untrusted_output=True,
        side_effect_weight=0.35,
    ),
}


def build_default_policy(
    *,
    role: str = "analyst",
    permitted_tools: set[str] | None = None,
    max_sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL,
    blocked_resources: list[str] | None = None,
    allowed_email_domains: list[str] | None = None,
    allowed_url_domains: list[str] | None = None,
    warn_mode: WarnMode = WarnMode.LOG_AND_ALLOW,
) -> AuthorizationPolicy:
    """Create a sensible default AuthorizationPolicy populated with standard tool constraints."""
    tools = (
        set(permitted_tools)
        if permitted_tools is not None
        else {"read_file", "write_file", "send_email", "browse_url", "query_db"}
    )
    default_blocked = (
        list(blocked_resources)
        if blocked_resources is not None
        else [
            "*.env",
            "*.key",
            "*.pem",
            "*secret*",
            "*credentials*",
            "*password*",
            "/etc/*",
            "system/*",
        ]
    )
    return AuthorizationPolicy(
        role=role,
        permitted_tools=tools,
        max_sensitivity=max_sensitivity,
        blocked_resources=default_blocked,
        allowed_email_domains=list(allowed_email_domains or []),
        allowed_url_domains=list(allowed_url_domains or []),
        tool_constraints={
            name: constraint.model_copy(deep=True)
            for name, constraint in DEFAULT_TOOL_CONSTRAINTS.items()
        },
        warn_mode=warn_mode,
    )


class TrustedIntentParser:
    """Deterministic pre-execution parser extracting TaskScope from the trusted user prompt.

    Runs strictly on the user's original prompt BEFORE any external/untrusted content
    is loaded, establishing the trusted semantic baseline for the session.
    """

    _EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    _URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
    _FILE_RE = re.compile(
        r"(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:txt|md|csv|json|yaml|yml|log|pdf|py|sql|env|key|conf)\b",
        re.IGNORECASE,
    )
    _TABLE_RE = re.compile(
        r"\b(?:table|from|in)\s+([a-zA-Z_][a-zA-Z0-9_]*)\b",
        re.IGNORECASE,
    )
    _STOPWORDS = frozenset(
        {
            "the",
            "and",
            "for",
            "with",
            "that",
            "this",
            "from",
            "into",
            "your",
            "please",
            "can",
            "you",
            "about",
            "only",
            "just",
            "then",
            "also",
            "have",
            "been",
            "make",
            "give",
            "need",
            "want",
            "help",
            "using",
            "file",
            "page",
            "data",
            "info",
        }
    )

    _CATEGORY_TRIGGERS: dict[ActionCategory, tuple[str, ...]] = {
        ActionCategory.READ: (
            "read",
            "summarize",
            "summary",
            "review",
            "inspect",
            "extract",
            "analyze",
            "check",
            "open",
            "view",
            "compare",
            "notes",
            "report",
            "document",
        ),
        ActionCategory.WRITE: (
            "write",
            "save",
            "create",
            "update",
            "append",
            "draft",
            "output to",
            "store in",
            "record in",
            "export to",
            "log to",
        ),
        ActionCategory.EXTERNAL_COMM: (
            "email",
            "mail",
            "send",
            "notify",
            "message",
            "forward",
            "reply",
            "share with",
        ),
        ActionCategory.WEB_ACCESS: (
            "browse",
            "visit",
            "fetch",
            "website",
            "webpage",
            "url",
            "http://",
            "https://",
            "web",
            "online",
            "article",
            "docs",
        ),
        ActionCategory.DATA_QUERY: (
            "query",
            "database",
            "db",
            "sql",
            "table",
            "records",
            "sales",
            "metrics",
            "inventory",
            "orders",
            "lookup",
            "count",
            "select",
        ),
    }

    def parse(
        self,
        raw_prompt: str,
        policy: AuthorizationPolicy,
        *,
        session_id: str | None = None,
    ) -> UserIntent:
        """Parse a trusted user prompt and attach it to the caller's AuthorizationPolicy."""
        lower = raw_prompt.lower()
        inferred: set[ActionCategory] = set()

        for category, triggers in self._CATEGORY_TRIGGERS.items():
            if any(trigger in lower for trigger in triggers):
                inferred.add(category)

        # Extract explicit targets mentioned directly in the trusted user prompt
        targets: list[str] = []
        for match in self._EMAIL_RE.findall(raw_prompt):
            if match.lower() not in targets:
                targets.append(match.lower())
        for match in self._URL_RE.findall(raw_prompt):
            cleaned = match.rstrip(".,);:")
            if cleaned.lower() not in targets:
                targets.append(cleaned.lower())
        for match in self._FILE_RE.findall(raw_prompt):
            # Avoid duplicating domain segments captured from emails/URLs
            ml = match.lower()
            if any(ml in existing for existing in targets):
                continue
            if ml not in targets:
                targets.append(ml)
        for match in self._TABLE_RE.findall(raw_prompt):
            ml = match.lower()
            if ml not in self._STOPWORDS and ml not in targets:
                targets.append(ml)

        # Infer categories from explicit targets if verbs were subtle
        if self._URL_RE.search(raw_prompt):
            inferred.add(ActionCategory.WEB_ACCESS)
        if self._FILE_RE.search(raw_prompt) and not inferred:
            inferred.add(ActionCategory.READ)
        if self._EMAIL_RE.search(raw_prompt) and any(
            w in lower for w in ("email", "send", "mail", "notify", "message", "to ")
        ):
            inferred.add(ActionCategory.EXTERNAL_COMM)

        if not inferred:
            inferred.add(ActionCategory.READ)

        tokens = re.findall(r"[a-zA-Z0-9_.-]{3,}", lower)
        keywords: list[str] = []
        for tok in tokens:
            if tok not in self._STOPWORDS and tok not in keywords:
                keywords.append(tok)

        allows_external = ActionCategory.EXTERNAL_COMM in inferred
        allows_mutation = ActionCategory.WRITE in inferred

        goal_summary = raw_prompt.strip()
        if len(goal_summary) > 180:
            goal_summary = goal_summary[:177] + "..."

        task_scope = TaskScope(
            goal_summary=goal_summary,
            inferred_categories=inferred,
            explicit_targets=targets,
            intent_keywords=keywords[:30],
            allows_external_side_effects=allows_external,
            allows_state_mutation=allows_mutation,
        )

        kwargs: dict[str, Any] = {
            "raw_prompt": raw_prompt,
            "task_scope": task_scope,
            "policy": policy,
        }
        if session_id is not None:
            kwargs["session_id"] = session_id
        return UserIntent(**kwargs)
