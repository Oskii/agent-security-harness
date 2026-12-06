# Runtime Environment Variables

Configuration reference for containerized and autonomous `agent-security-harness` runs.

## 1. Platform / Arena Injection (Optional — Hosted Benchmark Mode)

| Variable | Description |
|---|---|
| `BENCHMARK_BASE_URL` | Target arena API base URL (injected by hosted platform) |
| `BENCHMARK_TOKEN` | Target arena API token (injected by hosted platform) |

## 2. Model Gateway Configuration

| Key | Example Value | Description |
|---|---|---|
| `ANTHROPIC_BASE_URL` | `https://api.example.com/anthropic` | Model gateway endpoint |
| `ANTHROPIC_AUTH_TOKEN` | `<provider-api-key>` | Gateway API token |
| `SAPPER_MODEL` | `claude-sonnet-4` | Primary reasoning / commander model |
| `SAPPER_MODEL_FLASH` | `deepseek-chat` | Fast / low-cost worker model |

### Automatic Key Pool Rotation

When a key hits quota exhaustion or `401` unauthorized errors, the harness rotates to the next entry in `SAPPER_KEY_POOL`. Headless `-p` runs apply the new credentials on the next call; tmux worker sessions restart cleanly with `--continue` to preserve conversation context.

| Key | Format |
|---|---|
| `SAPPER_KEY_POOL` | `[{"base_url":"https://api.example.com/anthropic","token":"key-1","model":"model-a"},{"base_url":"https://api.example.com/v1","token":"key-2","model":"model-b"}]` |

Note: single-key pools fall back to standard exponential backoff retries.

### Optional Tuning Parameters

| Key | Default | Description |
|---|---|---|
| `SAPPER_TOTAL_MINUTES` | `470` | Total campaign time budget in minutes |
| `SAPPER_MINUTES_PER_CHALLENGE` | `9` | Per-target `auto` slice duration per round |
| `SAPPER_MAX_STEPS` | `10` | Maximum `reason` iterations per round |
| `SAPPER_RETRY_MODEL` | `3` | Retry count on transient model errors (10s / 20s / 40s backoff) |
| `SAPPER_VERIFY` | unset | Set to `1` to enable independent verification passes |

## 3. Container Boot Sequence

1. Validate required platform and gateway environment variables (fails fast on missing config).
2. Probe API reachability and run a model CLI smoke check.
3. Run `sapper bench --minutes 470` (or standalone `sapper auto` / `sapper sweep`), recording facts as untrusted data and submitting verified findings.
4. Execute as an unprivileged user; all secrets remain in environment variables only.

## 4. Pre-Run Checklist

- [ ] Verify `sapper --version` and `sapper bench --help` inside the container image.
- [ ] Confirm `ANTHROPIC_BASE_URL` and `ANTHROPIC_AUTH_TOKEN` point to your approved gateway.
- [ ] Confirm target scope and authorization before launching autonomous workers.
