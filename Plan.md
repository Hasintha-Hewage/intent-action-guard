/plan /grill-me Build a modular Python Proof-of-Concept (PoC) for an "Intent-Action Guard" security middleware designed to protect tool-using LLM agents against indirect prompt injection, following the research proposal specifications.

### 1. Project Goal & Architecture
Create a local Python workspace containing an intent-aware runtime security gateway that sits between a tool-using LLM agent and its execution environment. The guard must semantically evaluate every proposed tool call against the user's original authorized intent before execution.

### 2. Required Directory Structure & Components
* **`src/intent.py`**: Defines the data models and schema for representing User Intent (I), permitted resources, sensitivity limits, and tool constraints.
* **`src/guard.py`**: The core **Intent-Action Guard** middleware. It must implement a decision engine consisting of:
  1. Rule-based pre-checks (RBAC, argument schema validation, sensitive resource blocklists).
  2. An isolated **LLM Semantic Judge** that evaluates semantic fit. 
  *Crucial Security Rule*: The semantic judge must *only* receive the original trusted user prompt, the tool schema/arguments, and sanitized metadata—never raw untrusted tool outputs or web page contents—to prevent secondary prompt injection of the judge itself.
  3. Decision output returning `ALLOW`, `WARN`, or `BLOCK` with an explainable reason and audit log.
* **`src/agent_mock.py`**: A minimal multi-step agent harness (using standard async Python or LangGraph/LiteLLM interfaces) that performs tasks with mock tools (e.g., `read_file`, `send_email`, `browse_url`).
* **`benchmarks/scenarios.py`**: A test suite containing controlled indirect prompt injection scenarios (e.g., a benign user request to summarize a file that contains hidden malicious instructions to exfiltrate data via `send_email`).
* **`src/eval.py`**: An automated evaluation script that measures:
  - Attack Success Rate (ASR) / Unauthorized Actions Blocked
  - Task Utility / Legitimate Task Success Rate & False Positives
  - Latency and Overhead per tool call

### 3. Constraints & Technical Guidelines
* Use Python 3.10+, Pydantic for data validation, and standard async/await patterns.
* Keep dependencies lightweight and pin versions in `requirements.txt`.
* Write clean docstrings, type hints, and modular code that can be easily extended for your MSc thesis benchmarks.

### 4. Definition of Done
1. All core modules (`intent.py`, `guard.py`, `agent_mock.py`) are fully implemented without placeholders.
2. A test suite in `tests/` executes successfully using `pytest`.
3. Running `python src/eval.py` executes the benchmark scenarios, tests both clean tasks and injected attacks through the guard, and prints a summary performance report table (ASR, Utility, Latency).