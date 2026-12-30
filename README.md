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
- **Fail-safe operations**: automatic outbound secret redaction, primary/fallback LLM failover with per-provider circuit breakers, 12-hour non-composable human session grants, `0600` rotating JSONL audit logs, and per-file atomic writes with automatic rollback on write error via `install.py`.

## Getting Started

### Option 1: Install as an Agent Skill (Recommended)

Install the self-contained skill into `~/.agents/skills/agy-autopilot/`:

```bash
npx skills add ihainan/agy-autopilot --skill agy-autopilot
```

Once installed, ask Claude Code, Codex, or Antigravity to configure, inspect, or diagnose `agy-autopilot`, or run the bundled installer directly:

```bash
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --dry-run
python3 ~/.agents/skills/agy-autopilot/scripts/install.py
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --status
```

### Option 2: Clone and Run `install.py`

```bash
git clone https://github.com/ihainan/agy-autopilot.git
cd agy-autopilot

# Preview changes, then apply with per-file atomic writes & automatic rollback on write error
python3 install.py --dry-run
python3 install.py

# Health check, secret-masked audit logs, rollback preview/restore, or surgical uninstall
python3 install.py --status
python3 install.py --logs --limit 20
python3 install.py --rollback ~/.config/agy-autopilot/backups/<timestamp>-agy-autopilot --dry-run
python3 install.py --rollback ~/.config/agy-autopilot/backups/<timestamp>-agy-autopilot
python3 install.py --uninstall --dry-run
python3 install.py --uninstall
```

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

Create `~/.config/agy-autopilot/config.json` with `chmod 600` (any OpenAI-compatible `/chat/completions` endpoint works):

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
      "model": "deepseek/deepseek-chat",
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

- [Architecture & Security Model](docs/architecture.md) — detailed walkthrough of `permissions.ask` clearing, Layer 2A/2B local gates, `O_NOFOLLOW` script scanning, 4-section KV-cache prompt design, soft-deny escalation, and transactional rollback.
- [Agent Skill Guide](skills/agy-autopilot/SKILL.md) — instructions for AI assistants operating `agy-autopilot` diagnostics, topology customization, and Layer 2A self-protection boundaries.
