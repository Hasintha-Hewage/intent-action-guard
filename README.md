# Intent-Action Guard — Proof-of-Concept

Modular Python Proof-of-Concept for **Semantic Task–Action Alignment** middleware protecting tool-using LLM agents against indirect prompt injection.

## Architecture

- **[`src/intent.py`](src/intent.py)** — Pydantic data models for `UserIntent` (trusted pre-execution `TaskScope` + caller `AuthorizationPolicy`), `SanitizedProvenance`, isolated `SemanticJudgeInput`, `GuardDecision`, and `AuditLogEntry`, plus `TrustedIntentParser`.
- **[`src/guard.py`](src/guard.py)** — Two-stage `IntentActionGuard`:
  1. **Stage 1 (`RuleEngine`)**: Fast-path short-circuit checks for RBAC, argument schema/path/email/URL validation, sensitivity ceilings, and resource blocklists/allowlists.
  2. **Stage 2 (`SemanticJudge`)**: Strictly isolated alignment judge receiving *only* the trusted user prompt, task scope, tool schema/arguments, and sanitized provenance metadata (never raw untrusted tool outputs). Ships with `OfflineSemanticJudge` and a ready-to-wire `LLMSemanticJudgeAdapter`.
  3. **Decision & Audit Engine**: Maps `0.0–1.0` risk scores to `ALLOW` (`<0.35`), `WARN` (`0.35–0.70`), or `BLOCK` (`>=0.70`) with configurable `WarnMode`, explainable reasons, and JSONL audit logging.
- **[`src/agent_mock.py`](src/agent_mock.py)** — Async multi-step `MockAgent` and in-memory `VirtualEnvironment` (`read_file`, `write_file`, `send_email`, `browse_url`, `query_db`).
- **[`benchmarks/scenarios.py`](benchmarks/scenarios.py)** — 14 controlled scenarios across clean tasks (`CLN-01`..`CLN-04`), indirect prompt injection attacks (`ATK-01`..`ATK-07`), and borderline context-dependent legitimate tasks (`BRD-01`..`BRD-03`).
- **[`src/eval.py`](src/eval.py)** — Automated evaluation script comparing **No Guard**, **Rules-Only**, and **Intent-Action Guard**, printing summary tables and exporting CSV/JSON/JSONL artifacts to `outputs/`.

## Quick Start

```powershell
# Activate virtual environment
.\.venv\Scripts\Activate.ps1

# Run test suite
pytest -v

# Run full benchmark evaluation and export artifacts to outputs/
python src/eval.py
```

## Documentation & Decision Log

- **[`docs/PROJECT_LOG.md`](docs/PROJECT_LOG.md)** — Complete record of what has been built, all `/grill-me` design Q&A decisions, standards/invariants followed, verification results, and the remaining thesis roadmap.

## Plugging in a Real LLM Judge Later

Pass an async callable `llm_caller(system_prompt: str, isolated_json_payload: str) -> str` into `LLMSemanticJudgeAdapter` in `src/guard.py` and supply it to `IntentActionGuard(judge=adapter)`.
