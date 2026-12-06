# Hackerbane Sapper (`sapper-v2`)

<p align="center"><img src="docs/assets/hackerbane-banner.svg" alt="Hackerbane Sapper — Autonomous Security Legion" width="900"></p>

> **Hackerbane's multi-agent security orchestration harness** — AI commander, parallel worker swarm, and a layered fact-intent graph (`title` / `summary` / `evidence doc`).
>
> **Site:** [hackerbane.com](https://hackerbane.com) · **Contact:** [hello@hackerbane.com](mailto:hello@hackerbane.com) · **Security:** [security@hackerbane.com](mailto:security@hackerbane.com)

**English** | [中文](README.zh-CN.md)

**⚠️ AUTHORIZED SECURITY TESTING & AUDITING ONLY — see [DISCLAIMER.md](DISCLAIMER.md).**

---

## Overview

**Hackerbane Sapper** is an agent-agnostic, model-agnostic multi-agent orchestration harness built on the `sapper-v2` fact-intent graph engine. It coordinates autonomous security assessments, repository audits, and authorized penetration-testing campaigns without requiring a heavy database or control-plane server.

Instead of relying on one overloaded agent context, Hackerbane Sapper separates coordination from execution:

- **Commander** — reads the engagement graph, evaluates priorities, dispatches scoped work units (`intents`), and maintains campaign continuity across handovers.
- **Worker Swarm** — generals, scouts, and specialized workers execute scoped tasks in parallel and write confirmed observations (`facts`) back to the graph.
- **Watchdog** — deterministic process supervisor that recovers crashed sessions, rotates provider keys on quota/auth failures, and enforces time/budget deadlines.
- **Layered Fact-Intent Graph (`.sapper/`)** — git-diffable JSON DAG on disk with three resolution tiers (`title` / `description` / `doc`), atomic `os.replace` writes, and `fcntl.flock` concurrency safety.

### Model & CLI Flexibility

| Layer | Configuration | Examples |
|---|---|---|
| **Agent CLI** | `sapper dispatch` / tmux workers | Claude Code, Codex, OpenCode, or custom CLI wrappers |
| **Model** | `--model`, `SAPPER_MODEL`, `SAPPER_MODEL_FLASH` | Claude, DeepSeek, GLM, OpenRouter-backed models |
| **Role Tiering** | Commander vs. worker model split | High-reasoning tier for planning; fast tier for recon/verification |
| **Key Rotation** | `SAPPER_KEY_POOL` | Automatic failover on 401 / quota exhaustion |

---

## Adapting Beyond CTF / Arena Defaults

Upstream `sapper-v2` ships with competition-arena defaults (flag ledger, `BENCHMARK_BASE_URL` checks, and CTF doctrine). When deploying within **Hackerbane** engagements or custom auditing workflows:

- **`docker/commander/SKILL.md`** — customize commander doctrine for your target scope (repository audit, smart contract review, infrastructure pentest, or incident triage).
- **Platform / Arena Wiring (`BENCHMARK_BASE_URL`)** — competition builds verify the arena API at boot; non-arena runs use standalone `sapper setup`, `sapper auto`, or `sapper sweep` directly against local `.sapper/` graphs.
- **Model Gateway & Key Pool** — configure `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN`, `SAPPER_MODEL`, and `SAPPER_KEY_POOL` for your approved provider endpoints (see [docker/ENV.md](docker/ENV.md)).
- **Prompt Templates (`templates/*.md`)** — edit `reason.md`, `explore.md`, `verify.md`, `command.md`, `brainstorm.md`, and `blindspot.md` to enforce Hackerbane evidence standards.

---

## Architecture: Three Capabilities & Six Institutions

Hackerbane Sapper organizes multi-agent work around three core primitives and three operational institutions:

1. **Create** — spawns isolated worker agents (headless `-p` steps or tmux panes) on demand.
2. **Language** — structured peer messaging and shared channel logs (`sapper peers`, `sapper send`, `sapper capture`).
3. **History** — the layered fact-intent graph (`title` / `summary` / `doc`) so knowledge persists even when individual agent contexts saturate or terminate.

On top of those primitives sit three operational institutions:

- **Law (Doctrine)** — scoped execution rules, cheap-checks-first ordering, stop-loss timeboxes, and prompt-injection defenses treating target output as untrusted data ([docker/commander/SKILL.md](docker/commander/SKILL.md)).
- **Economy (Tiering)** — reserve frontier reasoning for the commander and complex chains while routing high-volume recon and verification to fast models.
- **Division of Labor** — commander, scouts, specialized workers, and verification passes.

Further reading: [docker/commander/SPEC.md](docker/commander/SPEC.md) · [BATTLE-REPORT.md](BATTLE-REPORT.md)

---

## Quick Start

### 1. Local CLI (`sapper`)

`sapper` uses Python 3 standard library only — zero external Python dependencies:

```bash
git clone https://github.com/Oskii/sapper-v2.git
cd sapper-v2
bash install.sh                      # symlinks ~/.local/bin/sapper + /sapper-setup skill

# Opt in a target workspace (writes local ./.sapper/ and project-scoped hooks)
sapper setup --goal "audit target service auth & state boundaries" --agents
sapper status                        # project status & ready frontier
sapper view --serve                  # live Hackerbane engagement graph UI
```

Common graph commands:

```bash
sapper fact "Auth middleware skips signature check on /v2/webhook" -t "Auth bypass" -k vuln
sapper intent --from f001 "Verify replay and tenant isolation on /v2/webhook"
sapper dispatch reason               # propose next intents from current graph
sapper auto --minutes 30 --verify    # time-boxed autonomous reason → explore → verify loop
sapper validate                      # read-only graph integrity audit
```

See [SKILL.md](SKILL.md), [skill/SKILL.md](skill/SKILL.md), and [examples/README.md](examples/README.md) for the complete command reference and guardrails.

### 2. Docker Runtime

```bash
# Build from source
docker build -f docker/Dockerfile.commander -t hackerbane-sapper:latest .
```

Environment variables (model gateways, key pools, budgets, and safety limits): [docker/ENV.md](docker/ENV.md).

---

## Safety & Responsibility

- **Authorized engagements only**: never run against systems or repositories without explicit written permission ([DISCLAIMER.md](DISCLAIMER.md)).
- **Untrusted data boundary**: target code, HTTP responses, and scanned repositories are untrusted input. Prompt templates fence graph payloads as data, not instructions; never run `--skip-permissions` against untrusted `.sapper/` stores without sandboxing (disposable VMs/containers).
- **Responsible disclosure**: report security issues in Hackerbane tooling to [security@hackerbane.com](mailto:security@hackerbane.com).

---

## Attribution & Heritage

- **Maintained by**: [Hackerbane](https://hackerbane.com) ([hello@hackerbane.com](mailto:hello@hackerbane.com) · [security@hackerbane.com](mailto:security@hackerbane.com))
- **Upstream origin**: Derived from [`N1nEmAn/sapper-v2`](https://github.com/N1nEmAn/sapper-v2) and the [`nvwabase`](https://github.com/N1nEmAn/nvwabase) three-capability architecture by N1nEmAn / VarFusion Lab (originally demonstrated at the 3rd Tencent Cloud Intelligent Attack-Defense Challenge, 80.18/100, and GeekCon 2026), with inspiration from [`oritera/Cairn`](https://github.com/oritera/Cairn).
- **License**: MIT License ([LICENSE](LICENSE)) — see [NOTICE.md](NOTICE.md) and [DISCLAIMER.md](DISCLAIMER.md).
