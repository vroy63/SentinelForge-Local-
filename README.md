# SentinelForge

An evidence-grounded agentic cyber defense workbench.

**Project thesis:** A security agent should not merely discuss an alert. It should plan
an investigation, call deterministic tools, inspect evidence, revise its hypotheses,
verify its conclusions and stop for human approval before consequential action.

## Status
🚧 Phase 1 (Investigation MVP) in progress.

## Setup
- WSL2 + Ubuntu 22.04
- Zeek 8.2.2
- Python 3.10 (venv)
- PostgreSQL 14

## Structure
- `apps/` — FastAPI + Streamlit entry points
- `agents/` — Agent nodes, prompts, state transitions
- `tools/` — Zeek/Suricata/NVD/KEV/EPSS/Sigma adapters
- `schemas/` — Pydantic contracts for evidence and findings
- `evaluation/` — Fixtures, labels, scoring, regression tests
- `docs/` — Architecture, threat model, decisions
- `tests/` — Unit, integration, end-to-end tests
