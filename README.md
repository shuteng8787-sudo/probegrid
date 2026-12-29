# ProbeGrid

[![ProbeGrid CI](https://github.com/shuteng8787-sudo/probegrid/actions/workflows/ci.yml/badge.svg)](https://github.com/shuteng8787-sudo/probegrid/actions/workflows/ci.yml)
[![AgentSpec Action](https://img.shields.io/badge/GitHub%20Action-agentspec--check%40v1-2ea44f?logo=githubactions)](https://github.com/shuteng8787-sudo/agentspec-check-action)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Multi-dimensional, ultra-lightweight **open-data verification & trust telemetry** built for an AI-saturated web. Rather than relying only on archival snapshots, ProbeGrid tests **live execution reliability**, **supply-chain anti-slop signals**, **protocol conformance**, and **machine-resolved forward calibration**.

- **Live Portal**: <https://shuteng8787-sudo.github.io/probegrid/>

## What It Answers

- *Is that remote MCP server in the Official Registry actually answering JSON-RPC 2.0 `initialize` today, or returning 401/405/5xx?* -> [`/e1/`](https://shuteng8787-sudo.github.io/probegrid/e1/)
- *Is an AI-hallucinated PyPI or npm package name still vacant (404), or has someone claimed it (slopsquatting risk)?* -> [`/e2/`](https://shuteng8787-sudo.github.io/probegrid/e2/)
- *Does a domain pass `/llms.txt`, W3C `tdmrep.json`, and A2A `agent-card.json` conformance checks in CI?* -> [`/e3/`](https://shuteng8787-sudo.github.io/probegrid/e3/)

## 30-Second Quickstart (Zero `npm` / `PyPI` Install Required)

### 1. Check a package name for slopsquatting signals (Pure Python 3 stdlib)

```bash
git clone --depth 1 https://github.com/shuteng8787-sudo/probegrid.git && cd probegrid
python e2-slopshield/collector.py --check pypi langchain-helper
```

### 2. Add AgentSpec Conformance Check to GitHub Actions (5 lines)

```yaml
# .github/workflows/agentspec.yml
on: [push, pull_request]
jobs:
  agentspec:
    runs-on: ubuntu-latest
    steps:
      - uses: shuteng8787-sudo/agentspec-check-action@v1
        with:
          url: https://your-domain.example
```

Embed a static badge for passing repos:

```markdown
[![AgentSpec Checked](https://img.shields.io/badge/AgentSpec-Checked-2ea44f)](https://github.com/shuteng8787-sudo/agentspec-check-action)
```

## Four Orthogonal Trust Tracks

| Track | Trust Mode | Directory | Live View | What It Measures |
| :--- | :--- | :--- | :--- | :--- |
| **E1 · LiveProbe** | Execution-Proof | `e1-mcp-liveprobe/` | [`/e1/`](https://shuteng8787-sudo.github.io/probegrid/e1/) | Transport-aware JSON-RPC 2.0 `initialize` health probes against up to 40 remote MCP servers listed in the Official MCP Registry (`live_handshake_ok`, `auth_gated_live`, `protocol_error`, `server_error`, `unreachable`). |
| **E2 · SlopShield** | Anti-Slop / Negative Signal | `e2-slopshield/` | [`/e2/`](https://shuteng8787-sudo.github.io/probegrid/e2/) | Monitors 50 AI-hallucination / slopsquat-prone PyPI & npm package names for sudden claim flips, newly registered lookalikes, and established clearances. Includes `--check <pypi\|npm> <pkg>` CLI. |
| **E3 · AgentSpec Check** | Protocol Conformance | `e3-agentspec-check/` | [`/e3/`](https://shuteng8787-sudo.github.io/probegrid/e3/) | Deterministic conformance validators + reusable GitHub Action (`action.yml`) + SVG badges for A2A `agent-card.json` / `agent.json`, W3C `tdmrep.json`, `/llms.txt`, and MCP `server.json`. |
| **E4 · TechOracle Brier** | Forward Calibration & Glass-Box | `e4-techoracle-brier/` | [`/e4/`](https://shuteng8787-sudo.github.io/probegrid/e4/) | Immutable, machine-resolved probability commitments (CISA KEV additions, slopsquat claims, `/llms.txt` adoption) with rolling Brier score and a public **Wall of Misses**. |

## Local Verification

```bash
python -m unittest discover -s e1-mcp-liveprobe/tests -v
python -m unittest discover -s e2-slopshield/tests -v
python -m unittest discover -s e3-agentspec-check/tests -v
python -m unittest discover -s e4-techoracle-brier/tests -v
python ops/build_site.py
```

## Disclaimer

ProbeGrid is an independent experimental open-data sandbox publishing objective technical telemetry and static protocol-conformance checks. It does not certify runtime safety, legal compliance, or financial outcomes.
