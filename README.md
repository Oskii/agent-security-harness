# Hackerbane Agent Correctness Harness (`agent-correctness-harness`)

<p align="center"><img src="docs/assets/hackerbane-banner.svg" alt="Hackerbane Agent Correctness Harness — Autonomous Correctness Legion" width="900"></p>

> **Hackerbane's multi-agent correctness orchestration harness** — AI commander, parallel worker swarm, and a layered fact-intent graph (`title` / `summary` / `evidence doc`).
>
> **Site:** `hackerbane.com` · **Contact:** `hello@hackerbane.com` · **Correctness:** `correctness@hackerbane.com`

**AUTHORIZED CORRECTNESS TESTING & AUDITING ONLY — see [DISCLAIMER.md](DISCLAIMER.md).**

---

## Overview

**Hackerbane Agent Correctness Harness** is an agent-agnostic, model-agnostic multi-agent orchestration harness built on the `bane` fact-intent graph engine. It coordinates autonomous correctness assessments, repository audits, and authorized penetration-testing campaigns without requiring a heavy database or control-plane server.

Instead of relying on one overloaded agent context, the harness separates coordination from execution:

- **Commander** — reads the engagement graph, evaluates priorities, dispatches scoped work units (`intents`), and maintains campaign continuity across handovers.
- **Worker Swarm** — generals, scouts, and specialized workers execute scoped tasks in parallel and write confirmed observations (`facts`) back to the graph.
- **Watchdog** — deterministic process supervisor that recovers crashed sessions, rotates provider keys on quota/auth failures, and enforces time/budget deadlines.
- **Layered Fact-Intent Graph (`.bane/`)** — git-diffable JSON DAG on disk with three resolution tiers (`title` / `description` / `doc`), atomic `os.replace` writes, and `fcntl.flock` concurrency safety.

### Model & CLI Flexibility

| Layer | Configuration | Examples |
|---|---|---|
| **Agent CLI** | `bane dispatch` / tmux workers | Claude Code, Codex, OpenCode, or custom CLI wrappers |
| **Model** | `--model`, `BANE_MODEL`, `BANE_MODEL_FLASH` | Claude, DeepSeek, OpenRouter-backed models |
| **Role Tiering** | Commander vs. worker model split | High-reasoning tier for planning; fast tier for recon/verification |
| **Key Rotation** | `BANE_KEY_POOL` | Automatic failover on 401 / quota exhaustion |

---

## Adapting for Custom & Audit Workflows

Upstream arena defaults include competition flag ledgers and `BENCHMARK_BASE_URL` checks. When deploying within **Hackerbane** engagements or standalone repository/infrastructure audits:

- **`docker/commander/SKILL.md`** — customize commander doctrine for your target scope (repository audit, smart contract review, infrastructure pentest, or incident triage).
- **Platform / Arena Wiring (`BENCHMARK_BASE_URL`)** — competition builds verify the arena API at boot; standalone runs use `bane setup`, `bane auto`, or `bane sweep` directly against local `.bane/` graphs.
- **Model Gateway & Key Pool** — configure `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN`, `BANE_MODEL`, and `BANE_KEY_POOL` for your approved provider endpoints (see [docker/ENV.md](docker/ENV.md)).
- **Prompt Templates (`templates/*.md`)** — edit `reason.md`, `explore.md`, `verify.md`, `command.md`, `brainstorm.md`, and `blindspot.md` to enforce Hackerbane evidence standards.

---

## Architecture: Three Capabilities & Six Institutions

The harness organizes multi-agent work around three core primitives and three operational institutions:

1. **Create** — spawns isolated worker agents (headless `-p` steps or tmux panes) on demand.
2. **Language** — structured peer messaging and shared channel logs (`bane peers`, `bane send`, `bane capture`).
3. **History** — the layered fact-intent graph (`title` / `summary` / `doc`) so knowledge persists even when individual agent contexts saturate or terminate.

On top of those primitives sit three operational institutions:

- **Law (Doctrine)** — scoped execution rules, cheap-checks-first ordering, stop-loss timeboxes, and prompt-injection defenses treating target output as untrusted data ([docker/commander/SKILL.md](docker/commander/SKILL.md)).
- **Economy (Tiering)** — reserve frontier reasoning for the commander and complex chains while routing high-volume recon and verification to fast models.
- **Division of Labor** — commander, scouts, specialized workers, and verification passes.

Further reading: [docker/commander/SPEC.md](docker/commander/SPEC.md) · [BATTLE-REPORT.md](BATTLE-REPORT.md)

---

## Quick Start

### 1. Local CLI (`bane`)

`bane` uses Python 3 standard library only — zero external Python dependencies:

```bash
git clone git@github.com:Oskii/agent-correctness-harness.git
cd agent-correctness-harness
bash install.sh                      # symlinks ~/.local/bin/bane + /bane-setup skill

# Opt in a target workspace (writes local ./.bane/ and project-scoped hooks)
bane setup --goal "audit target service auth & state boundaries" --agents
bane status                        # project status & ready frontier
bane view --serve                  # live Hackerbane engagement graph UI (or --root runs/ for War Board)
bane watch                         # read-only live terminal dashboard for SSH/headless sessions
```

Common graph commands:

```bash
bane fact "Auth middleware skips signature check on /v2/webhook" -t "Auth bypass" -k finding -d severity=high
bane intent --from f001 "Verify replay and tenant isolation on /v2/webhook"
bane dispatch reason                        # propose next intents from current graph
bane auto --minutes 30 --verify --parallel 2  # time-boxed autonomous reason -> explore -> verify loop
bane report --format md --out report.md     # export structured correctness assessment report
bane validate                               # read-only graph integrity audit
```

See [SKILL.md](SKILL.md), [skill/SKILL.md](skill/SKILL.md), and [examples/README.md](examples/README.md) for the complete command reference and guardrails.

### 2. Docker Runtime

```bash
# Build from source
docker build -f docker/Dockerfile.commander -t hackerbane-agent-harness:latest .
```

Environment variables (model gateways, key pools, budgets, and safety limits): [docker/ENV.md](docker/ENV.md).

---

## Safety & Responsibility

- **Authorized engagements only**: never run against systems or repositories without explicit written permission ([DISCLAIMER.md](DISCLAIMER.md)).
- **Untrusted data boundary**: target code, HTTP responses, and scanned repositories are untrusted input. Prompt templates fence graph payloads as data, not instructions; never run `--skip-permissions` against untrusted `.bane/` stores without sandboxing (disposable VMs/containers).
- **Responsible disclosure**: report correctness issues in Hackerbane tooling to `correctness@hackerbane.com`.

---

## Attribution & License

- **Maintained by**: Hackerbane (`hackerbane.com` · `hello@hackerbane.com` · `correctness@hackerbane.com`)
- **Upstream origin**: Derived from an upstream MIT-licensed fact-graph harness (Copyright (c) 2026 N1nEmAn), distributed under the MIT License.
- **License**: MIT License ([LICENSE](LICENSE)) — see [NOTICE.md](NOTICE.md) and [DISCLAIMER.md](DISCLAIMER.md).
