# agy-autopilot

[![CI](https://github.com/ihainan/agy-autopilot/actions/workflows/ci.yml/badge.svg)](https://github.com/ihainan/agy-autopilot/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Claude-Code-style conversation-intent permission hook for Antigravity CLI (`agy`). Replaces static `permissions.ask` prefix prompts with context-aware 3-state intent classification, 3-strike soft-deny self-correction, outbound secret masking, and multi-provider failover using only the Python 3.11+ standard library — no daemon or persistent CLI required.

![agy-autopilot architecture](docs/assets/architecture.svg)

## Overview

- **Zero-dependency single-file runtime (`hook.py`)**: runs directly under `PreToolUse` (15 s) and `PostToolUse` (3 s) across `run_command`, `write_file`, `edit_file`, and `call_mcp_tool`.
- **Sub-5 ms local gates**: Layer 2A blocks catastrophic commands, credential/hook tampering, and hidden script redlines (`O_NOFOLLOW`); Layer 2B fast-paths verified safe local pipelines, dev hosts, and workspace edits with zero LLM calls.
- **3-state intent classification & self-correction**: evaluates high-impact actions against `#T0_CURRENT` and the preceding assistant proposal anchor, returning `allow`, `soft_deny` (2 self-correction turns before escalating to `force_ask`), or unconditional `hard_deny`.
- **Fail-safe operations**: automatic outbound secret redaction, primary/fallback LLM failover with per-provider circuit breakers, 12-hour non-composable human session grants, `0600` rotating JSONL audit logs, live `--verify` provider probing, and per-file atomic writes with automatic rollback on write error via `install.py`.

## Getting Started

### Option 1: Install as an Agent Skill (Recommended)

1. Install the self-contained skill globally into `~/.agents/skills/agy-autopilot/`:

```bash
npx skills add -g ihainan/agy-autopilot --skill agy-autopilot
```

2. Open `agy` and paste a single prompt — no pre-written `config.json` needed:

```text
Use the agy-autopilot skill to interactively configure and enable intent-aware Auto Mode
```

The agent will inspect your environment (`--status`), guide you through selecting a classifier provider preset (`deepseek`, `openrouter`, `openai`, `vercel`, `local`, or any OpenAI-compatible endpoint) plus optional workstation topology or custom rules, explain what existing rules are preserved or backed up, inject credentials safely via environment variable (`--api-key-env`) or hidden interactive TTY prompt (`--prompt-key`, never in chat or shell history), run a live `--verify` connectivity and 3-state JSON verdict check before touching `hooks.json` or `settings.json`, write `0600` `~/.config/agy-autopilot/config.json`, and activate the hooks.

### Option 2: Command-Line Setup (`install.py`)

Clone the repo (or run `~/.agents/skills/agy-autopilot/scripts/install.py` directly):

```bash
git clone https://github.com/ihainan/agy-autopilot.git
cd agy-autopilot

# First-time setup using a built-in preset + env var key + live connectivity verification
# Built-in presets: deepseek, openrouter, openai, vercel, local
python3 install.py --preset deepseek --api-key-env DEEPSEEK_API_KEY --verify --dry-run
python3 install.py --preset deepseek --api-key-env DEEPSEEK_API_KEY --verify

# Or Vercel AI Gateway with per-request Zero Data Retention (ZDR: zeroDataRetention=true,
# reasoning.enabled=false, deepseek/deepseek-v4.1-flash, timeout_seconds=4.5).
# Accepts AI_GATEWAY_API_KEY or VERCEL_API_KEY; pass --clear-fallbacks when switching from non-ZDR fallbacks.
python3 install.py --preset vercel --api-key-env AI_GATEWAY_API_KEY --clear-fallbacks --verify

# Or prompt securely for the API key in an interactive terminal (hidden input, refuses non-TTY)
python3 install.py --preset openrouter --prompt-key --verify

# Or point at a local OpenAI-compatible server (Ollama, vLLM, etc.) with zero API key
python3 install.py --preset local --base-url http://127.0.0.1:11434/v1 --model qwen3:8b --verify

# Combine with optional topology, custom_rules, or fallback provider in a single command
python3 install.py --preset deepseek --api-key-env DEEPSEEK_API_KEY \
  --topology-file topology.json --custom-rules-file custom_rules.json \
  --fallback-file fallback.json --fallback-api-key-env OPENROUTER_API_KEY --verify

# Health check, standalone provider probe, secret-masked audit logs, rollback, or surgical uninstall
python3 install.py --status
python3 install.py --verify
python3 install.py --logs --limit 20
python3 install.py --rollback ~/.config/agy-autopilot/backups/<timestamp>-agy-autopilot --dry-run
python3 install.py --rollback ~/.config/agy-autopilot/backups/<timestamp>-agy-autopilot
python3 install.py --uninstall --dry-run
python3 install.py --uninstall
```

> **Zero-leakage key handling**: `install.py` intentionally rejects `--api-key` plaintext CLI flags so credentials must be supplied via `--api-key-env ENV_NAME`, `--api-key-file FILE` (`0600` regular file, opened with `O_NOFOLLOW`), or `--prompt-key` (interactive TTY hidden `getpass` input only) rather than command-line arguments.

> **Existing rules preservation, backup & lossless recovery**: Before modifying any file, `install.py` creates a SHA-256-verified snapshot under `~/.config/agy-autopilot/backups/<timestamp>-agy-autopilot/`. All non-permission `settings.json` keys, existing `permissions.allow` rules, user `permissions.deny` rules (upgrading legacy non-RE2 force-push regexes and adding self-protection), and other hooks in `hooks.json` are preserved intact. Existing static `permissions.ask` rules are cleared to `[]` so `PreToolUse` owns intent decisions, and can be restored anytime via surgical `python3 install.py --uninstall` (which keeps your post-install settings/hooks and restores the original pre-install `permissions.ask` rules from the initial backup when `permissions.ask` is still empty (`[]`) and the initial backup under `~/.config/agy-autopilot/backups/` is present — never overwriting custom `ask` rules added post-install; preview `would_restore_ask_count` via `--uninstall --dry-run`) or full `python3 install.py --rollback <backup-dir>`.

If you are upgrading from an older `agent-kit` installation (`~/.config/agent-kit/local/agy-classifier.json` and `agy-3layer-classifier` in `hooks.json`), `install.py` automatically imports your legacy config into `~/.config/agy-autopilot/config.json` (`0600`) **only when `config.json` does not yet exist**, removes the legacy hook entry and script to prevent double LLM calls, and records everything in `manifest.json` for one-command rollback.

### Option 3: Manual JSON Setup (No Installer Script)

Copy `hook.py` to `~/.gemini/config/hooks/agy_autopilot_hook.py` (`chmod 700`), register it in `~/.gemini/config/hooks.json`, and clear static `permissions.ask` in `~/.gemini/antigravity-cli/settings.json`:

```json
{
  "agy-autopilot": {
    "enabled": true,
    "PreToolUse": [{ "matcher": "run_command|write_file|edit_file|call_mcp_tool", "hooks": [{ "type": "command", "command": "python3 -B ~/.gemini/config/hooks/agy_autopilot_hook.py", "timeout": 15 }] }],
    "PostToolUse": [{ "matcher": "run_command|write_file|edit_file|call_mcp_tool", "hooks": [{ "type": "command", "command": "python3 -B ~/.gemini/config/hooks/agy_autopilot_hook.py", "timeout": 3 }] }]
  }
}
```

Inspect audit decisions anytime with standard shell tools:

```bash
tail -n 20 ~/.local/state/agy-autopilot/decisions.jsonl | jq .
```

Restart Antigravity CLI (or run `agy --resume`) after updating `hooks.json` or `settings.json`.

## Configuration

`install.py --preset ...` generates `~/.config/agy-autopilot/config.json` (`chmod 600`) automatically, or you can edit it directly (any OpenAI-compatible `/chat/completions` endpoint works):

```json
{
  "enabled": true,
  "name": "primary",
  "base_url": "https://api.deepseek.com",
  "api_key": "YOUR_API_KEY",
  "model": "deepseek-chat",
  "timeout_seconds": 3.2,
  "total_timeout_seconds": 8.5,
  "fallback_providers": [
    {
      "name": "openrouter-fallback",
      "base_url": "https://openrouter.ai/api/v1",
      "api_key": "YOUR_FALLBACK_KEY",
      "model": "deepseek/deepseek-chat-v3-0324",
      "timeout_seconds": 4.5,
      "extra_body": { "reasoning": { "enabled": false } }
    }
  ],
  "topology": {
    "workspace_roots": ["~/code"],
    "dev_hosts": ["dev-box.example.com"],
    "readonly_build_hosts": ["ci-builder.example.com"],
    "force_push_exempt_remotes": ["scratch-build"],
    "trusted_internal_domains": ["corp.example"],
    "prod_deploy_script_patterns": ["deploy-prod", "prod-deploy"],
    "notes": "Staging cluster is staging.example.com"
  },
  "custom_rules": {
    "allow": [],
    "soft_deny": ["DatabaseMigration: require explicit confirmation before running schema migrations"],
    "hard_deny": []
  }
}
```

### Environment Variable Overrides

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGY_AUTOPILOT_CONFIG` | `~/.config/agy-autopilot/config.json` | Classifier config path (falls back to `AGY_CLASSIFIER_CONFIG` or legacy `agy-classifier.json`) |
| `AGY_AUTOPILOT_STATE` | `~/.local/state/agy-autopilot/state.json` | Circuit breakers, caches, pending asks, and session grants (`AGY_CLASSIFIER_STATE` compatible) |
| `AGY_AUTOPILOT_AUDIT_LOG` | `~/.local/state/agy-autopilot/decisions.jsonl` | Rotating `0600` masked decision log (`AGY_CLASSIFIER_AUDIT_LOG` compatible) |
| `AGY_AUTOPILOT_HOME` | `$HOME` | Override canonical home directory for path resolution (`AGY_CLASSIFIER_HOME` compatible) |

## Documentation

- [Architecture & Security Model](docs/architecture.md) — detailed walkthrough of `permissions.ask` clearing, Layer 2A/2B local gates, `O_NOFOLLOW` script scanning, 4-section KV-cache prompt design, soft-deny escalation, zero-leakage onboarding, and transactional rollback.
- [Agent Skill Guide](skills/agy-autopilot/SKILL.md) — instructions for AI assistants operating interactive onboarding, `--verify` checks, diagnostics, topology/custom_rules customization, and Layer 2A self-protection boundaries.
