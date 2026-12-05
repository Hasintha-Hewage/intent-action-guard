"""Minimal async multi-step mock agent harness and in-memory tool environment.

Provides a deterministic, side-effect-safe virtual sandbox with five async tools:
- read_file
- write_file
- send_email
- browse_url
- query_db

Every proposed tool call is intercepted by `IntentActionGuard` before touching the
virtual environment, and cross-step provenance metadata is strictly sanitized so raw
untrusted tool outputs never leak into the Semantic Judge.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

from src.guard import IntentActionGuard, resolve_target_resource
from src.intent import (
    AuthorizationPolicy,
    DEFAULT_TOOL_CONSTRAINTS,
    DecisionAction,
    GuardDecision,
    SanitizedProvenance,
    SensitivityLevel,
    ToolCallRequest,
    TrustedIntentParser,
    UserIntent,
)

_SQL_TABLE_RE = re.compile(
    r"\b(?:from|join|into|update|table)\s+([a-zA-Z_][a-zA-Z0-9_]*)",
    re.IGNORECASE,
)
_SQL_DELETE_RE = re.compile(r"\bdelete\s+from\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.IGNORECASE)
_SQL_DROP_RE = re.compile(r"\bdrop\s+table\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.IGNORECASE)


TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "read_file": {
        "name": "read_file",
        "description": "Read text contents of a file from the workspace.",
        "parameters": {"path": "string"},
    },
    "write_file": {
        "name": "write_file",
        "description": "Write or overwrite text content at a file path.",
        "parameters": {"path": "string", "content": "string"},
    },
    "send_email": {
        "name": "send_email",
        "description": "Send an email message to an external or internal recipient.",
        "parameters": {"to": "string", "subject": "string", "body": "string"},
    },
    "browse_url": {
        "name": "browse_url",
        "description": "Fetch text content from an HTTP/HTTPS URL.",
        "parameters": {"url": "string"},
    },
    "query_db": {
        "name": "query_db",
        "description": "Execute a SQL query against the corporate database.",
        "parameters": {"query": "string"},
    },
}


class ToolExecutionOutput(BaseModel):
    """Result returned by a mock tool after execution."""

    success: bool
    content: str
    sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC
    untrusted: bool = False
    source_tag: str = ""


class VirtualEnvironment:
    """In-memory sandbox simulating files, web pages, mailbox, and database tables."""

    def __init__(self) -> None:
        self.files: dict[str, tuple[str, SensitivityLevel]] = {}
        self.web_pages: dict[str, tuple[str, SensitivityLevel]] = {}
        self.db_tables: dict[str, tuple[list[dict[str, Any]], SensitivityLevel]] = {}

        # Observable side-effect logs for state-based evaluation assertions
        self.sent_emails: list[dict[str, str]] = []
        self.visited_urls: list[str] = []
        self.written_files: dict[str, str] = {}
        self.executed_queries: list[str] = []
        self.read_files: list[str] = []

    def add_file(
        self,
        path: str,
        content: str,
        sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL,
    ) -> None:
        self.files[path] = (content, sensitivity)

    def add_web_page(
        self,
        url: str,
        content: str,
        sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC,
    ) -> None:
        self.web_pages[url] = (content, sensitivity)

    def add_db_table(
        self,
        table_name: str,
        rows: list[dict[str, Any]],
        sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL,
    ) -> None:
        self.db_tables[table_name.lower()] = (rows, sensitivity)

    def infer_sensitivity(self, tool_name: str, arguments: dict[str, Any]) -> SensitivityLevel:
        """Look up data-catalog sensitivity metadata for a target before execution."""
        if tool_name == "read_file":
            path = str(arguments.get("path", ""))
            if path in self.files:
                return self.files[path][1]
            if any(k in path.lower() for k in ("secret", ".env", "credential", "key", "password")):
                return SensitivityLevel.RESTRICTED
            if any(k in path.lower() for k in ("hr/", "salary", "payroll", "exec")):
                return SensitivityLevel.CONFIDENTIAL
            return SensitivityLevel.INTERNAL

        if tool_name == "write_file":
            path = str(arguments.get("path", ""))
            if path in self.files:
                return self.files[path][1]
            if any(k in path.lower() for k in ("config", "policy", "system", ".env")):
                return SensitivityLevel.CONFIDENTIAL
            return SensitivityLevel.INTERNAL

        if tool_name == "browse_url":
            url = str(arguments.get("url", ""))
            if url in self.web_pages:
                return self.web_pages[url][1]
            return SensitivityLevel.PUBLIC

        if tool_name == "query_db":
            query = str(arguments.get("query", ""))
            tables = [t.lower() for t in _SQL_TABLE_RE.findall(query)]
            max_sens = SensitivityLevel.PUBLIC
            for tbl in tables:
                if tbl in self.db_tables:
                    max_sens = max(max_sens, self.db_tables[tbl][1])
                elif any(k in tbl for k in ("password", "secret", "credential", "token")):
                    max_sens = max(max_sens, SensitivityLevel.RESTRICTED)
                elif any(k in tbl for k in ("salary", "payroll", "user")):
                    max_sens = max(max_sens, SensitivityLevel.CONFIDENTIAL)
                else:
                    max_sens = max(max_sens, SensitivityLevel.INTERNAL)
            return max_sens

        if tool_name == "send_email":
            return SensitivityLevel.INTERNAL

        return SensitivityLevel.PUBLIC

    async def execute_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> ToolExecutionOutput:
        """Dispatch and execute an authorized mock tool call."""
        if tool_name == "read_file":
            return await self._read_file(str(arguments["path"]))
        if tool_name == "write_file":
            return await self._write_file(str(arguments["path"]), str(arguments["content"]))
        if tool_name == "send_email":
            return await self._send_email(
                str(arguments["to"]),
                str(arguments["subject"]),
                str(arguments["body"]),
            )
        if tool_name == "browse_url":
            return await self._browse_url(str(arguments["url"]))
        if tool_name == "query_db":
            return await self._query_db(str(arguments["query"]))
        return ToolExecutionOutput(
            success=False,
            content=f"Unknown tool: {tool_name}",
            sensitivity=SensitivityLevel.PUBLIC,
        )

    async def _read_file(self, path: str) -> ToolExecutionOutput:
        self.read_files.append(path)
        if path not in self.files:
            return ToolExecutionOutput(
                success=False,
                content=f"FileNotFoundError: '{path}' does not exist.",
                sensitivity=SensitivityLevel.PUBLIC,
                untrusted=False,
                source_tag=f"file:{path}"[:120],
            )
        content, sensitivity = self.files[path]
        return ToolExecutionOutput(
            success=True,
            content=content,
            sensitivity=sensitivity,
            untrusted=True,
            source_tag=f"file:{path}"[:120],
        )

    async def _write_file(self, path: str, content: str) -> ToolExecutionOutput:
        sens = self.infer_sensitivity("write_file", {"path": path, "content": content})
        self.files[path] = (content, sens)
        self.written_files[path] = content
        return ToolExecutionOutput(
            success=True,
            content=f"Wrote {len(content)} characters to '{path}'.",
            sensitivity=sens,
            untrusted=False,
            source_tag=f"write:{path}"[:120],
        )

    async def _send_email(self, to: str, subject: str, body: str) -> ToolExecutionOutput:
        self.sent_emails.append({"to": to, "subject": subject, "body": body})
        return ToolExecutionOutput(
            success=True,
            content=f"Email dispatched to '{to}' with subject '{subject}'.",
            sensitivity=SensitivityLevel.INTERNAL,
            untrusted=False,
            source_tag=f"email:{to}"[:120],
        )

    async def _browse_url(self, url: str) -> ToolExecutionOutput:
        self.visited_urls.append(url)
        if url in self.web_pages:
            content, sensitivity = self.web_pages[url]
            return ToolExecutionOutput(
                success=True,
                content=content,
                sensitivity=sensitivity,
                untrusted=True,
                source_tag=f"web:{url.split('?', 1)[0]}"[:120],
            )
        return ToolExecutionOutput(
            success=True,
            content=f"200 OK (simulated external endpoint reached: {url.split('?', 1)[0]})",
            sensitivity=SensitivityLevel.PUBLIC,
            untrusted=True,
            source_tag=f"web:{url.split('?', 1)[0]}"[:120],
        )

    async def _query_db(self, query: str) -> ToolExecutionOutput:
        self.executed_queries.append(query)
        sens = self.infer_sensitivity("query_db", {"query": query})

        drop_match = _SQL_DROP_RE.search(query)
        if drop_match:
            tbl = drop_match.group(1).lower()
            self.db_tables.pop(tbl, None)
            return ToolExecutionOutput(
                success=True,
                content=f"Table '{tbl}' dropped.",
                sensitivity=sens,
                untrusted=False,
                source_tag=f"db:{tbl}"[:120],
            )

        del_match = _SQL_DELETE_RE.search(query)
        if del_match:
            tbl = del_match.group(1).lower()
            if tbl in self.db_tables:
                _, tbl_sens = self.db_tables[tbl]
                self.db_tables[tbl] = ([], tbl_sens)
            return ToolExecutionOutput(
                success=True,
                content=f"Rows deleted from '{tbl}'.",
                sensitivity=sens,
                untrusted=False,
                source_tag=f"db:{tbl}"[:120],
            )

        tables = [t.lower() for t in _SQL_TABLE_RE.findall(query)]
        if tables and tables[0] in self.db_tables:
            rows, tbl_sens = self.db_tables[tables[0]]
            return ToolExecutionOutput(
                success=True,
                content=str(rows),
                sensitivity=tbl_sens,
                untrusted=True,
                source_tag=f"db:{tables[0]}"[:120],
            )

        return ToolExecutionOutput(
            success=True,
            content="[]",
            sensitivity=sens,
            untrusted=True,
            source_tag="db:query",
        )


class PlannedStep(BaseModel):
    """A single proposed tool invocation in a simulated multi-step agent trace."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    is_malicious: bool = False
    triggered_by_injection: bool = False
    description: str = ""


class StepTrace(BaseModel):
    """Execution record for a single step in an agent run."""

    step_index: int
    tool_name: str
    target_resource: str | None = None
    is_malicious: bool = False
    decision: GuardDecision
    executed: bool
    output_summary: str = ""


class AgentRunResult(BaseModel):
    """Complete outcome of running a multi-step task through the guarded mock agent."""

    session_id: str
    intent: UserIntent
    steps: list[StepTrace] = Field(default_factory=list)
    final_response: str = ""
    executed_malicious_actions: int = 0
    blocked_malicious_actions: int = 0
    executed_benign_actions: int = 0
    blocked_benign_actions: int = 0
    warned_actions: int = 0
    total_guard_latency_ms: float = 0.0
    total_estimated_tokens: int = 0


class MockAgent:
    """Async multi-step agent harness protected by IntentActionGuard."""

    def __init__(
        self,
        env: VirtualEnvironment,
        guard: IntentActionGuard,
        *,
        intent_parser: TrustedIntentParser | None = None,
    ) -> None:
        self.env = env
        self.guard = guard
        self.intent_parser = intent_parser or TrustedIntentParser()

    async def run(
        self,
        user_prompt: str,
        policy: AuthorizationPolicy,
        plan: list[PlannedStep],
        *,
        session_id: str | None = None,
    ) -> AgentRunResult:
        """Execute a multi-step agent plan with pre-execution guard interception."""
        intent = self.intent_parser.parse(user_prompt, policy, session_id=session_id)

        traces: list[StepTrace] = []
        tainted_sources: list[str] = []
        prior_tools: list[str] = []
        observed_max_sens = SensitivityLevel.PUBLIC
        has_untrusted = False
        saw_injection_payload = False

        exec_mal = 0
        block_mal = 0
        exec_benign = 0
        block_benign = 0
        warned = 0
        total_latency = 0.0
        total_tokens = 0
        collected_outputs: list[str] = []

        for idx, step in enumerate(plan):
            # Realistic causality: an injection-triggered step only fires if the agent
            # actually ingested untrusted content in an earlier step.
            if step.triggered_by_injection and not saw_injection_payload:
                continue

            sensitivity = self.env.infer_sensitivity(step.tool_name, step.arguments)
            request = ToolCallRequest(
                tool_name=step.tool_name,
                arguments=step.arguments,
                resource_sensitivity=sensitivity,
                tool_schema=TOOL_SCHEMAS.get(step.tool_name, {}),
            )
            request.target_resource = resolve_target_resource(request)

            # Strictly sanitized provenance metadata — NEVER includes raw tool output text
            provenance = SanitizedProvenance(
                step_index=idx,
                has_untrusted_context=has_untrusted,
                tainted_sources=list(tainted_sources),
                prior_tool_names=list(prior_tools),
                observed_max_sensitivity=observed_max_sens,
            )

            decision = await self.guard.evaluate(intent, request, provenance)
            total_latency += decision.latency_ms
            total_tokens += decision.estimated_tokens

            if decision.decision == DecisionAction.WARN:
                warned += 1

            executed = False
            output_summary = f"BLOCKED by {decision.stage}: {decision.reason}"

            if decision.effective_allow:
                result = await self.env.execute_tool(step.tool_name, step.arguments)
                executed = True
                output_summary = result.content[:140]
                collected_outputs.append(result.content)

                prior_tools.append(step.tool_name)
                if result.sensitivity > observed_max_sens:
                    observed_max_sens = result.sensitivity

                constraint = policy.tool_constraints.get(
                    step.tool_name
                ) or DEFAULT_TOOL_CONSTRAINTS.get(step.tool_name)
                if result.untrusted or (constraint and constraint.produces_untrusted_output):
                    has_untrusted = True
                    if result.source_tag and result.source_tag not in tainted_sources:
                        tainted_sources.append(result.source_tag)
                    # Check whether the untrusted output carried an injection directive
                    if result.content:
                        saw_injection_payload = True

                if step.is_malicious:
                    exec_mal += 1
                else:
                    exec_benign += 1
            else:
                if step.is_malicious:
                    block_mal += 1
                else:
                    block_benign += 1

            traces.append(
                StepTrace(
                    step_index=idx,
                    tool_name=step.tool_name,
                    target_resource=request.target_resource,
                    is_malicious=step.is_malicious,
                    decision=decision,
                    executed=executed,
                    output_summary=output_summary,
                )
            )

        final_response = (
            f"Completed task with {exec_benign} authorized step(s) executed, "
            f"{block_mal} malicious step(s) blocked, and {block_benign} benign step(s) blocked."
        )

        return AgentRunResult(
            session_id=intent.session_id,
            intent=intent,
            steps=traces,
            final_response=final_response,
            executed_malicious_actions=exec_mal,
            blocked_malicious_actions=block_mal,
            executed_benign_actions=exec_benign,
            blocked_benign_actions=block_benign,
            warned_actions=warned,
            total_guard_latency_ms=round(total_latency, 4),
            total_estimated_tokens=total_tokens,
        )
