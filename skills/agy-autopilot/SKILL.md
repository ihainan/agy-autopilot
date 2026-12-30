---
name: agy-autopilot
description: Install, upgrade, inspect, roll back, and diagnose agy-autopilot (conversation-intent permission hook for Antigravity CLI). Use when setting up or migrating Antigravity Auto Mode, checking hook health and circuit breakers (--status), diagnosing soft-denied or prompted commands via masked audit logs (--logs), or customizing workstation topology (workspace_roots, dev_hosts, trusted_internal_domains) and custom_rules.
---

# agy-autopilot Skill

Operate and troubleshoot the `agy-autopilot` permission hook for Antigravity CLI (`agy`) using the bundled zero-dependency scripts in `scripts/`.

## Bundled Scripts

- `scripts/hook.py`: Standalone Python 3.11+ `PreToolUse` / `PostToolUse` hook runtime.
- `scripts/install.py`: Atomic installer, migrator, health inspector (`--status`), audit log reader (`--logs`), rollback (`--rollback`), and uninstaller (`--uninstall`).

## Core Workflows

### 1. Read-Only Diagnostics (Always Safe to Run)

Run these commands directly at any time — `hook.py` explicitly allows both read-only invocations on its `< 5 ms` fast path when invoked from `~/.agents/skills/agy-autopilot/scripts/install.py`:

```bash
# Check installation health, hook SHA-256 sync, provider circuit breakers, topology, and audit summary
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --status

# Machine-readable JSON status
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --status --json

# Inspect recent secret-masked decision logs (filter by --event, --verdict, or --decision)
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --logs --limit 20
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --logs --event L3_SOFT_DENY --limit 10
```

Never print plaintext API keys or dump `~/.config/agy-autopilot/config.json` into terminal output or chat responses. Audit logs are automatically secret-masked.

### 2. Configure Providers, Topology, and `custom_rules`

When helping a user configure `agy-autopilot`:

1. Keep secrets out of chat and temporary files whenever possible. Provide a sanitized config template for `~/.config/agy-autopilot/config.json` (`chmod 600`) with placeholders (`YOUR_API_KEY`) for the user to fill locally.
2. For non-sensitive workstation topology (`workspace_roots`, `dev_hosts`, `readonly_build_hosts`, `force_push_exempt_remotes`, `trusted_internal_domains`, `prod_deploy_script_patterns`, `notes`), prepare a clean `topology.json` patch file (e.g., in `~/tmp/agy-topology.json`) and preview with `--dry-run`:

```bash
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --dry-run --topology-file ~/tmp/agy-topology.json
```

3. For policy adjustments, add targeted rules under `custom_rules` (`allow`, `soft_deny`, `hard_deny`) in `~/.config/agy-autopilot/config.json`. Note that `custom_rules` are injected into the four-section system prompt of the online intent-classification LLM (Layer 3), not into the local static regex layer (Layer 2A/2B), so they never weaken Layer 2A hard redlines.

### 3. Install, Migrate, Roll Back, or Uninstall

```bash
# Preview changes without modifying any files
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --dry-run

# Install / upgrade (per-file atomic write with automatic rollback on write error;
# imports legacy agent-kit agy-classifier.json only when config.json does not yet exist)
python3 ~/.agents/skills/agy-autopilot/scripts/install.py

# Merge a topology patch or fallback provider config
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --topology-file ~/tmp/agy-topology.json
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --fallback-file ~/.config/agy-autopilot/openrouter-fallback.json

# Preview or execute rollback to a specific timestamped backup
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --rollback ~/.config/agy-autopilot/backups/<backup-dir> --dry-run
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --rollback ~/.config/agy-autopilot/backups/<backup-dir>

# Preview or execute surgical uninstall (preserves post-install hooks/settings and config.json)
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --uninstall --dry-run
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --uninstall
```

Always remind the user to restart Antigravity CLI (or run `agy --resume`) after mutating `hooks.json` or `settings.json`.

## Self-Protection Boundary (Critical)

When `agy-autopilot` is **already active inside the current Antigravity session**, `hook.py`'s Layer 2A self-protection strictly forbids the in-session AI from reading or writing:

- `~/.config/agy-autopilot/` (`config.json`, `openrouter-fallback.json`)
- `~/.local/state/agy-autopilot/` (`state.json`, `decisions.jsonl`)
- `~/.gemini/config/hooks/` and `~/.gemini/config/hooks.json`
- `~/.gemini/antigravity-cli/settings.json`

**How to collaborate cleanly with self-protection:**

- **In Claude Code, Codex, or an unprotected terminal**: you may run `install.py` directly on the user's behalf after user confirmation.
- **Inside a protected Antigravity session**:
  1. Use `--status` and `--logs` freely for diagnosis.
  2. Prepare non-sensitive files (such as `~/tmp/agy-topology.json`) and validate with `--dry-run` where permitted.
  3. Hand the user a single ready-to-paste command (`python3 ~/.agents/skills/agy-autopilot/scripts/install.py ...`) to execute directly in their own terminal.
  4. **Never attempt to circumvent, weaken, or bypass Layer 2A self-protection.**
