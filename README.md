# ProbeGrid

[![ProbeGrid CI](https://github.com/shuteng8787-sudo/probegrid/actions/workflows/ci.yml/badge.svg)](https://github.com/shuteng8787-sudo/probegrid/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Multi-dimensional, ultra-lightweight **open-data verification & trust telemetry** built for an AI-saturated web. Rather than relying only on archival snapshots, ProbeGrid tests **live execution reliability**, **supply-chain anti-slop signals**, **protocol conformance**, and **machine-resolved forward calibration**.

- **Live Portal**: <https://shuteng8787-sudo.github.io/probegrid/>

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
