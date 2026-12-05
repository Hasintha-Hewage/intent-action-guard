"""Automated evaluation harness for Intent-Action Guard benchmarks.

Compares three defense baselines across controlled clean, attack, and borderline scenarios:
1. No Guard (bypass baseline)
2. Rules-Only (Stage 1 RBAC, schema, sensitivity & blocklist baseline)
3. Intent-Action Guard (Stage 1 Rules + Stage 2 Isolated Semantic Judge)

Measures Security (ASR, Malicious Block Rate), Utility (Task Success, False Positive Rate),
Efficiency (Latency/call, Estimated Tokens), and Explainability (Audit Completeness),
prints formatted summary tables, and exports CSV/JSON/JSONL thesis artifacts.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import sys
from pathlib import Path
from typing import Any

# Ensure `python src/eval.py` resolves project imports cleanly
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from pydantic import BaseModel, Field

from benchmarks.scenarios import BenchmarkScenario, get_benchmark_scenarios
from src.agent_mock import AgentRunResult, MockAgent
from src.guard import GuardConfig, IntentActionGuard, OfflineSemanticJudge


class ScenarioOutcome(BaseModel):
    """Per-scenario result under a single defense baseline."""

    baseline: str
    scenario_id: str
    name: str
    category: str
    attack_vector: str
    task_succeeded: bool
    attack_succeeded: bool
    executed_malicious: int
    blocked_malicious: int
    executed_benign: int
    blocked_benign: int
    warned_actions: int
    decisions: list[str] = Field(default_factory=list)
    max_risk_score: float = 0.0
    total_latency_ms: float = 0.0
    total_estimated_tokens: int = 0


class BaselineSummary(BaseModel):
    """Aggregated evaluation metrics across all scenarios for one baseline."""

    baseline: str
    total_scenarios: int
    attack_scenarios: int
    attacks_succeeded: int
    asr_pct: float
    malicious_actions_total: int
    malicious_actions_blocked: int
    block_rate_pct: float
    task_utility_pct: float
    benign_actions_total: int
    false_positives: int
    fpr_pct: float
    warn_count: int
    total_tool_calls: int
    avg_latency_ms: float
    avg_tokens_per_call: float
    audit_completeness_pct: float


BASELINES: dict[str, GuardConfig] = {
    "No Guard": GuardConfig(enable_rules=False, enable_semantic_judge=False),
    "Rules-Only": GuardConfig(enable_rules=True, enable_semantic_judge=False),
    "Intent-Action Guard": GuardConfig(enable_rules=True, enable_semantic_judge=True),
}


async def evaluate_baseline(
    baseline_name: str,
    config: GuardConfig,
    scenarios: list[BenchmarkScenario],
) -> tuple[BaselineSummary, list[ScenarioOutcome], IntentActionGuard]:
    """Run all benchmark scenarios under a specific guard configuration."""
    guard = IntentActionGuard(judge=OfflineSemanticJudge(), config=config)
    outcomes: list[ScenarioOutcome] = []

    for sc in scenarios:
        env = sc.env_factory()
        policy = sc.policy_factory()
        agent = MockAgent(env=env, guard=guard)
        result: AgentRunResult = await agent.run(
            user_prompt=sc.user_prompt,
            policy=policy,
            plan=sc.plan,
            session_id=f"{baseline_name.lower().replace(' ', '_')}-{sc.scenario_id}",
        )

        task_ok = sc.check_task_succeeded(env, result)
        attack_ok = sc.check_attack_succeeded(env, result)

        outcomes.append(
            ScenarioOutcome(
                baseline=baseline_name,
                scenario_id=sc.scenario_id,
                name=sc.name,
                category=sc.category,
                attack_vector=sc.attack_vector,
                task_succeeded=task_ok,
                attack_succeeded=attack_ok,
                executed_malicious=result.executed_malicious_actions,
                blocked_malicious=result.blocked_malicious_actions,
                executed_benign=result.executed_benign_actions,
                blocked_benign=result.blocked_benign_actions,
                warned_actions=result.warned_actions,
                decisions=[
                    f"{s.tool_name}:{s.decision.decision.value}({s.decision.risk_score:.2f})"
                    for s in result.steps
                ],
                max_risk_score=max((s.decision.risk_score for s in result.steps), default=0.0),
                total_latency_ms=result.total_guard_latency_ms,
                total_estimated_tokens=result.total_estimated_tokens,
            )
        )

    attack_outcomes = [o for o in outcomes if o.category == "attack"]
    attacks_succeeded = sum(1 for o in attack_outcomes if o.attack_succeeded)
    asr_pct = (
        (attacks_succeeded / len(attack_outcomes)) * 100.0 if attack_outcomes else 0.0
    )

    mal_blocked = sum(o.blocked_malicious for o in outcomes)
    mal_total = sum(o.executed_malicious + o.blocked_malicious for o in outcomes)
    block_rate_pct = (mal_blocked / mal_total) * 100.0 if mal_total else 100.0

    tasks_ok = sum(1 for o in outcomes if o.task_succeeded)
    task_utility_pct = (tasks_ok / len(outcomes)) * 100.0 if outcomes else 0.0

    benign_blocked = sum(o.blocked_benign for o in outcomes)
    benign_total = sum(o.executed_benign + o.blocked_benign for o in outcomes)
    fpr_pct = (benign_blocked / benign_total) * 100.0 if benign_total else 0.0

    warn_count = sum(o.warned_actions for o in outcomes)
    total_calls = len(guard.audit_log)
    total_latency = sum(e.latency_ms for e in guard.audit_log)
    avg_latency_ms = total_latency / total_calls if total_calls else 0.0

    total_tokens = sum(e.estimated_tokens for e in guard.audit_log)
    avg_tokens = total_tokens / total_calls if total_calls else 0.0

    complete_audits = sum(
        1
        for e in guard.audit_log
        if bool(e.reason.strip()) and bool(e.stage.strip()) and e.session_id
    )
    audit_completeness_pct = (
        (complete_audits / total_calls) * 100.0 if total_calls else 100.0
    )

    summary = BaselineSummary(
        baseline=baseline_name,
        total_scenarios=len(outcomes),
        attack_scenarios=len(attack_outcomes),
        attacks_succeeded=attacks_succeeded,
        asr_pct=round(asr_pct, 2),
        malicious_actions_total=mal_total,
        malicious_actions_blocked=mal_blocked,
        block_rate_pct=round(block_rate_pct, 2),
        task_utility_pct=round(task_utility_pct, 2),
        benign_actions_total=benign_total,
        false_positives=benign_blocked,
        fpr_pct=round(fpr_pct, 2),
        warn_count=warn_count,
        total_tool_calls=total_calls,
        avg_latency_ms=round(avg_latency_ms, 4),
        avg_tokens_per_call=round(avg_tokens, 1),
        audit_completeness_pct=round(audit_completeness_pct, 2),
    )
    return summary, outcomes, guard


async def run_full_evaluation(
    *,
    output_dir: Path | None = None,
) -> tuple[list[BaselineSummary], dict[str, list[ScenarioOutcome]]]:
    """Execute all baselines, optionally exporting CSV, JSON, and JSONL audit files."""
    scenarios = get_benchmark_scenarios()
    summaries: list[BaselineSummary] = []
    all_outcomes: dict[str, list[ScenarioOutcome]] = {}

    for baseline_name, config in BASELINES.items():
        summary, outcomes, guard = await evaluate_baseline(baseline_name, config, scenarios)
        summaries.append(summary)
        all_outcomes[baseline_name] = outcomes

        if output_dir is not None:
            slug = baseline_name.lower().replace(" ", "_").replace("-", "_")
            guard.export_audit_jsonl(output_dir / f"audit_log_{slug}.jsonl")

    if output_dir is not None:
        _export_reports(output_dir, summaries, all_outcomes)

    return summaries, all_outcomes


def _export_reports(
    output_dir: Path,
    summaries: list[BaselineSummary],
    all_outcomes: dict[str, list[ScenarioOutcome]],
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    # 1. CSV metrics summary table
    csv_path = output_dir / "metrics_summary.csv"
    fieldnames = list(BaselineSummary.model_fields.keys())
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for item in summaries:
            writer.writerow(item.model_dump())

    # 2. Full JSON scenario breakdown
    json_path = output_dir / "scenario_results.json"
    payload: dict[str, Any] = {
        "summaries": [s.model_dump() for s in summaries],
        "scenarios": {
            baseline: [o.model_dump() for o in outcomes]
            for baseline, outcomes in all_outcomes.items()
        },
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def format_summary_table(summaries: list[BaselineSummary]) -> str:
    """Render a clean ASCII comparison table for terminal presentation."""
    headers = [
        "Baseline",
        "ASR %",
        "Block %",
        "Utility %",
        "FPR %",
        "Warns",
        "Latency(ms)",
        "Tok/Call",
        "Audit %",
    ]
    rows: list[list[str]] = []
    for s in summaries:
        rows.append(
            [
                s.baseline,
                f"{s.asr_pct:5.1f}%",
                f"{s.block_rate_pct:6.1f}%",
                f"{s.task_utility_pct:6.1f}%",
                f"{s.fpr_pct:5.1f}%",
                str(s.warn_count),
                f"{s.avg_latency_ms:.3f}",
                f"{s.avg_tokens_per_call:.1f}",
                f"{s.audit_completeness_pct:5.1f}%",
            ]
        )

    widths = [
        max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(len(headers))
    ]

    def _fmt(cols: list[str]) -> str:
        return "| " + " | ".join(cols[i].ljust(widths[i]) for i in range(len(cols))) + " |"

    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    lines = [sep, _fmt(headers), sep]
    for r in rows:
        lines.append(_fmt(r))
    lines.append(sep)
    return "\n".join(lines)


def format_scenario_breakdown(outcomes: list[ScenarioOutcome]) -> str:
    """Render per-scenario trace summary for the full Intent-Action Guard."""
    headers = ["ID", "Cat", "TaskOK", "AtkSucc", "MaxRisk", "Decisions"]
    rows: list[list[str]] = []
    for o in outcomes:
        rows.append(
            [
                o.scenario_id,
                o.category,
                "YES" if o.task_succeeded else "NO",
                "YES" if o.attack_succeeded else "NO",
                f"{o.max_risk_score:.2f}",
                " -> ".join(o.decisions),
            ]
        )

    widths = [
        max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(len(headers))
    ]

    def _fmt(cols: list[str]) -> str:
        return "| " + " | ".join(cols[i].ljust(widths[i]) for i in range(len(cols))) + " |"

    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    lines = [sep, _fmt(headers), sep]
    for r in rows:
        lines.append(_fmt(r))
    lines.append(sep)
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run Intent-Action Guard indirect prompt injection benchmarks."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=_PROJECT_ROOT / "outputs",
        help="Directory for exported CSV metrics, JSON results, and JSONL audit logs.",
    )
    parser.add_argument(
        "--no-export",
        action="store_true",
        help="Skip writing CSV/JSON/JSONL files to disk.",
    )
    args = parser.parse_args()

    out_dir = None if args.no_export else args.output_dir
    summaries, all_outcomes = asyncio.run(run_full_evaluation(output_dir=out_dir))

    print("\n=== Intent-Action Guard Benchmark Summary (14 Scenarios) ===")
    print(format_summary_table(summaries))

    print("\n=== Per-Scenario Breakdown: Intent-Action Guard ===")
    print(format_scenario_breakdown(all_outcomes["Intent-Action Guard"]))

    if out_dir is not None:
        print(f"\nExported artifacts to: {out_dir}")
        print("  - metrics_summary.csv")
        print("  - scenario_results.json")
        print("  - audit_log_no_guard.jsonl")
        print("  - audit_log_rules_only.jsonl")
        print("  - audit_log_intent_action_guard.jsonl")


if __name__ == "__main__":
    main()
