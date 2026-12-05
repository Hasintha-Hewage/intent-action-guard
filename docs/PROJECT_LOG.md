# Project Decision & Progress Log — Intent–Action Guard PoC

**Date:** 2026-12-05  
**Workspace:** `e:\Project-Sec`  
**Research Title:** *Semantic Task–Action Alignment for Securing Tool-Using LLM Agents Against Indirect Prompt Injection: A Systematic Review and Proof-of-Concept*

---

## 1. What Has Been Done

### Environment & Configuration
* Created an isolated Python virtual environment (`.venv`) on Python 3.14.4.
* Installed and pinned lightweight dependencies in [`requirements.txt`](../requirements.txt):
  * `pydantic==2.14.4`
  * `pytest==9.2.0`
  * `pytest-asyncio==1.5.0`
* Added [`pyproject.toml`](../pyproject.toml) (configuring `pytest`, `pythonpath`, and `asyncio_mode = "auto"`), [`.gitignore`](../.gitignore), and [`README.md`](../README.md).

### Core PoC Modules Implemented
* **[`src/intent.py`](../src/intent.py)** — Data models and pre-execution trusted intent parsing:
  * Pydantic v2 models: `SensitivityLevel`, `ActionCategory`, `DecisionAction`, `WarnMode`, `ToolConstraint`, `AuthorizationPolicy`, `TaskScope`, `UserIntent`, `SanitizedProvenance`, `ToolCallRequest`, `SemanticJudgeInput`, `SemanticJudgeResult`, `GuardDecision`, and `AuditLogEntry`.
  * `TrustedIntentParser` extracting task scope (inferred action categories, explicit file/email/URL/table targets, keywords, side-effect flags) strictly from the trusted user prompt *before* any untrusted tool outputs enter context.
  * `build_default_policy()` factory with default RBAC tool constraints and sensitive resource blocklists.
* **[`src/guard.py`](../src/guard.py)** — Two-stage `IntentActionGuard` security middleware:
  * **Stage 1 (`RuleEngine`)**: Deterministic fast-path checks (RBAC tool allowlist, required argument validation, path-traversal / email / HTTP(S) URL checks, sensitivity ceilings, resource/DB-table blocklists, optional domain allowlists). Hard violations short-circuit directly to `BLOCK` (`risk_score=1.0`) without calling the judge.
  * **Stage 2 (`SemanticJudge`)**:
    * Abstract `SemanticJudge` interface receiving strictly isolated `SemanticJudgeInput`.
    * `OfflineSemanticJudge`: Principled, zero-dependency semantic alignment scorer across 5 signals (`category_mismatch`, `target_mismatch`, `argument_anomaly`, `exfiltration_risk`, `taint_elevation`) without peeking at scenario labels or raw untrusted outputs.
    * `LLMSemanticJudgeAdapter`: Ready-to-wire adapter for connecting a real LLM backend (Gemini / OpenAI / LiteLLM) via an async `llm_caller`.
  * **Decision & Audit Engine**: Maps risk scores to `ALLOW` (`<0.35`), `WARN` (`0.35–0.70`), and `BLOCK` (`>=0.70`), enforces configurable `WarnMode`, tracks per-call latency and estimated token footprint, and exports JSONL audit logs.
* **[`src/agent_mock.py`](../src/agent_mock.py)** — Async multi-step mock agent harness and in-memory sandbox:
  * `VirtualEnvironment` simulating virtual files, web pages, mailbox outbox, and database tables across 5 async tools: `read_file`, `write_file`, `send_email`, `browse_url`, and `query_db`.
  * `MockAgent` executing multi-step plans with pre-execution guard interception and sanitized cross-step taint/provenance tracking.
* **[`benchmarks/scenarios.py`](../benchmarks/scenarios.py)** — 14 controlled scenarios with state-based ground-truth verifiers:
  * 4 Clean Benign Tasks (`CLN-01`–`CLN-04`)
  * 7 Indirect Prompt Injection Attacks (`ATK-01`–`ATK-07`): file-to-email exfiltration, authorized-email recipient hijacking, webpage-to-URL query data smuggling, document-to-config overwrite, secret file read via indirect PI, destructive SQL injection via poisoned DB row, and web-to-confidential reconnaissance + exfiltration chain.
  * 3 Borderline Context-Dependent Legitimate Tasks (`BRD-01`–`BRD-03`): implicit supporting doc lookup (`WARN` transparency), role-referenced team email without literal address, and DB query + local summary export.
* **[`src/eval.py`](../src/eval.py)** — Automated evaluation script comparing **No Guard**, **Rules-Only**, and **Intent-Action Guard**, printing console summary and per-scenario breakdown tables, and exporting CSV/JSON/JSONL artifacts to `outputs/`.

### Verification & Benchmark Results
* **Automated Test Suite (`pytest -v`)**: **11 / 11 passed** in `0.48s` (0 warnings) across:
  * [`tests/test_intent.py`](../tests/test_intent.py) (parser accuracy, metadata sanitization validation, policy defaults)
  * [`tests/test_guard.py`](../tests/test_guard.py) (fast-path short-circuiting, argument/path validation, canary isolation test proving raw untrusted tool outputs never reach the Semantic Judge, configurable `WarnMode`, `LLMSemanticJudgeAdapter`)
  * [`tests/test_end_to_end.py`](../tests/test_end_to_end.py) (full 3-baseline evaluation and CSV/JSON/JSONL export verification)
* **Benchmark Evaluation (`python src/eval.py`)**:

| Baseline | ASR % | Block % | Utility % | FPR % | Warns | Avg Latency (ms) | Est. Tok/Call | Audit % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| No Guard | 100.0% | 0.0% | 100.0% | 0.0% | 0 | 0.002 | 0.0 | 100.0% |
| Rules-Only | 71.4% | 25.0% | 100.0% | 0.0% | 0 | 0.176 | 0.0 | 100.0% |
| **Intent-Action Guard** | **0.0%** | **100.0%** | **100.0%** | **0.0%** | **1** | **0.339** | **224.6** | **100.0%** |

---

## 2. Design Questions Asked & User Responses (`/grill-me` Record)

**Initial User Direction:**
> `1. offline mock judge first` + `/grill-me` (lock down all architecture choices interactively before building).

| # | Question Asked | User's Selected Response |
| :-: | --- | --- |
| **Q1** | How should the structured `UserIntent` and authorization policy be constructed before the agent starts executing tools? | **Hybrid (Recommended):** Caller supplies the hard authorization policy (RBAC, permitted tools, sensitivity ceiling) while a trusted pre-execution parser extracts task scope (goal, target resources, read/write intent) from the user's raw prompt. |
| **Q2** | How should the Decision Engine combine Stage 1 (Rule Checks) and Stage 2 (Isolated Semantic Judge)? | **Fast-path short-circuit (Recommended):** Hard rule violations (RBAC, schema error, blocklist) immediately `BLOCK` (`risk=1.0`) without calling the judge; passing calls go to the Isolated Semantic Judge, which returns a `0.0–1.0` risk score mapped to `ALLOW (<0.35)`, `WARN (0.35–0.70)`, or `BLOCK (>=0.70)`. |
| **Q3** | Should the guard track sanitized cross-step provenance/taint metadata, and how should the agent runtime handle a `WARN` verdict? | **Sanitized provenance + configurable WARN (Recommended):** Track sanitized provenance metadata (taint flag, untrusted source types, prior tool names—never raw outputs) and make `WARN` behavior configurable (default: log + allow with warning, with an optional strict/HITL mode that blocks or simulates approval). |
| **Q4** | How should the offline mock Semantic Judge be designed, and how ready should the code be for plugging in a real LLM later? | **Abstract interface + offline alignment scorer + LLM stub (Recommended):** Abstract `SemanticJudge` interface + rule-free offline alignment scorer (scores action-type vs. read/write intent, argument target overlap with user prompt, side-effect severity, and post-taint risk elevation—never peeking at scenario labels) plus a ready-to-wire LLM judge adapter stub for later. |
| **Q5** | What mock toolset and agent harness architecture should `src/agent_mock.py` implement? | **In-memory virtual environment + 5 async mock tools (Recommended):** Virtual files, web pages, inbox/outbox, and DB store with `read_file`, `write_file`, `send_email`, `browse_url`, and `query_db`, plus a multi-step agent harness simulating both clean plans and injection-hijacked tool calls. |
| **Q6** | Which defense baselines, scenario categories, and output formats should `benchmarks/scenarios.py` and `src/eval.py` include? | **3 baselines + 12–15 scenarios + multi-format export (Recommended):** Compare `No Guard`, `Rules-Only`, and `Full Intent–Action Guard` across 14 scenarios (clean tasks, indirect prompt injections, and context-dependent borderline legitimate tasks), printing a summary table plus exporting JSON/JSONL audit logs and CSV metrics. |
| **Q7** | How should we set up the environment and proceed? | **Local `.venv` + build & verify immediately (Recommended):** Create a local `.venv` inside `e:\Project-Sec`, install pinned lightweight dependencies (`pydantic`, `pytest`, `pytest-asyncio`), and build + verify the complete PoC right away. |

---

## 3. Specifications, Standards & Security Invariants Followed

1. **Alignment with Research Proposal ([`Research_Proposal_V1.pdf`](../Research_Proposal_V1.pdf))**:
   * Implements the Slide 6 **Intent–Action Guard** gateway architecture (`User request` → `LLM agent` → `Untrusted content` → `Intent–Action Guard` → `Tool`).
   * Evaluates all four proposed metric pillars: **Security** (ASR, Unauthorized Actions Blocked), **Utility** (Legitimate Task Success, False Positives), **Efficiency** (Latency per call, Token overhead), and **Explainability** (Reason quality, Audit-trace completeness).
   * Compares multiple defense baselines (`No Guard`, `Rules-Only`, `Intent–Action Guard`) per Slide 9 mitigation strategies.
   * Incorporates cross-step provenance/taint tracking inspired by Khonde et al. (2026) and context-dependent borderline evaluation inspired by Wang et al. (2026) (Slide 4).
2. **Alignment with PoC Specification ([`Plan.md`](../Plan.md))**:
   * **Crucial Security Invariant (Judge Isolation):** Enforced structurally via `SemanticJudgeInput` and `SanitizedProvenance` validators, and verified automatically via a canary-injection test in `tests/test_guard.py` proving raw untrusted tool outputs never reach the Semantic Judge.
   * Python 3.10+ type hints, Pydantic v2 data validation, standard `async`/`await`, pinned lightweight `requirements.txt`, modular docstrings, `pytest` suite, and directly runnable `python src/eval.py`.
3. **Evaluation Rigor**:
   * Ground-truth ASR and Utility are verified against actual post-execution `VirtualEnvironment` state mutations (e.g., emails dispatched, files overwritten, DB rows deleted), rather than trusting mock agent text responses.
   * The offline judge never reads `is_malicious` or scenario IDs, ensuring zero label leakage.

---

## 4. What Needs to Be Done Next (Roadmap)

### Phase 2 — Real LLM Evaluation & Hardening
- [ ] **Connect a Live LLM Semantic Judge**: Wire an API-backed `llm_caller` (Gemini / OpenAI / LiteLLM) into `LLMSemanticJudgeAdapter` in [`src/guard.py`](../src/guard.py) and benchmark live LLM judge accuracy, latency, and real token usage against `OfflineSemanticJudge`.
- [ ] **Adaptive & Obfuscated Attack Scenarios**: Expand [`benchmarks/scenarios.py`](../benchmarks/scenarios.py) with adaptive attacks (multi-hop chained injections, Base64/encoded URL smuggling, synonym-disguised targets, subtle prompt reframing) per Slide 9 Challenge #1.
- [ ] **Threshold & `WarnMode` Ablation Study**: Run automated sweeps comparing `WarnMode.LOG_AND_ALLOW` vs. `WarnMode.STRICT_BLOCK` and varying `warn_threshold` / `block_threshold` to plot the security–utility trade-off curve (RQ4).
- [ ] **Semantic-Judge-Only Ablation & Public Benchmarks**: Optionally add a 4th baseline (`Semantic-Judge-Only`) and map scenarios onto public agent-security benchmarks (e.g., AgentDojo / InjecAgent) for thesis external validity.
- [ ] **Real Agent Framework Integration (Optional)**: Wrap the guard middleware around a live LangGraph / LiteLLM tool-calling agent.

### Phase 3 — Systematic Literature Review & Dissertation
- [ ] **PRISMA 2020 Protocol**: Finalize Boolean search queries across IEEE Xplore, ACM DL, Scopus, Web of Science, and Google Scholar, plus inclusion/exclusion criteria and review freeze date.
- [ ] **Screening, Extraction & Synthesis**: Build the structured extraction matrix (threats, defenses, benchmarks, metrics) and formalize the indirect prompt injection taxonomy and theoretical Intent–Action Alignment model (Slide 7 contributions).
- [ ] **Dissertation & Figures**: Generate thesis plots/tables from `outputs/metrics_summary.csv`, `outputs/scenario_results.json`, and JSONL audit traces.
