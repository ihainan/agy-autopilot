---
name: agy-autopilot
description: Interactively configure, verify, install, upgrade, inspect, roll back, and diagnose agy-autopilot (conversation-intent permission hook for Antigravity CLI). Use when setting up Antigravity Auto Mode for the first time (no pre-written config.json needed), checking hook health and circuit breakers (--status), verifying LLM provider connectivity (--verify), diagnosing soft-denied or prompted commands via masked audit logs (--logs), or customizing workstation topology and custom_rules.
---

# agy-autopilot Skill

Operate, configure, and troubleshoot the `agy-autopilot` permission hook for Antigravity CLI (`agy`) using the bundled zero-dependency scripts in `scripts/`.

## Bundled Scripts & Path Resolution

Always resolve `scripts/install.py` **relative to the directory containing this `SKILL.md`**:

- Global install (`npx skills add -g ihainan/agy-autopilot --skill agy-autopilot`): `~/.agents/skills/agy-autopilot/scripts/install.py`
- Project-local install (`npx skills add ihainan/agy-autopilot --skill agy-autopilot`): `<workspace>/.agents/skills/agy-autopilot/scripts/install.py`

In the examples below, replace `~/.agents/skills/agy-autopilot/scripts/install.py` with the resolved path if installed project-locally.

- `scripts/hook.py`: Standalone Python 3.11+ `PreToolUse` / `PostToolUse` hook runtime.
- `scripts/install.py`: Zero-config bootstrapper, preset/key/topology/custom-rules installer, live connectivity verifier (`--verify`), health inspector (`--status`), masked audit log reader (`--logs`), rollback (`--rollback`), and surgical uninstaller (`--uninstall`).

## Core Workflows

### 1. Interactive Onboarding & Reconfiguration (Zero Manual `config.json` Required)

Follow these four steps whenever a user asks to configure, set up, or enable `agy-autopilot` — even on a brand-new machine with no `~/.config/agy-autopilot/config.json` or `~/.gemini/antigravity-cli/settings.json`:

#### Step 1: Inspect Current Environment

Run the read-only status check first:

```bash
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --status --json
```

> **Note for first-time setup**: Before `agy-autopilot` is installed, `--status --json` returning `"overall": "WARN"` with process exit code `1` is **normal and expected**. Parse the JSON payload (`installed`, `config_exists`, `settings_ask_count`, `providers`, `detected_env_keys`) and continue directly to Step 2 instead of stopping on exit code `1`. `detected_env_keys` reports **only variable names** from `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, `OPENAI_API_KEY`, `AI_GATEWAY_API_KEY`, `VERCEL_API_KEY` — never secret values.

#### Step 2: Gather Preferences with Concise Questions

Ask the user only what is needed, making **zero assumptions** about private hosts or personal paths:

1. **Classifier LLM Provider**: Ask which OpenAI-compatible endpoint they want to use:
   - Built-in presets (`--preset`):
     - `deepseek` (`https://api.deepseek.com`, `deepseek-chat`, thinking disabled)
     - `openrouter` (`https://openrouter.ai/api/v1`, `deepseek/deepseek-chat-v3-0324`, reasoning disabled)
     - `openai` (`https://api.openai.com/v1`, `gpt-4.1-mini`)
     - `vercel` (`https://ai-gateway.vercel.sh/v1`, `deepseek/deepseek-v4.1-flash`, `AI_GATEWAY_API_KEY` / `VERCEL_API_KEY`, per-request Zero Data Retention `providerOptions.gateway.zeroDataRetention: true` and `reasoning.enabled: false` enabled by default, `timeout_seconds: 4.5`)
     - `local` (`http://127.0.0.1:8000/v1`, `local-model`, no API key required — override with `--base-url` and `--model`, e.g. Ollama `http://127.0.0.1:11434/v1`)
   - Or any custom OpenAI-compatible endpoint (`--base-url URL --model MODEL`).
   - If the user is switching to a Zero Data Retention (ZDR) provider such as `--preset vercel` from a prior setup that had non-ZDR fallback providers (or `openrouter-fallback.json`), recommend passing `--clear-fallbacks` to clear `fallback_providers` and record `"ignore_default_fallback_file": true` in `config.json` (without modifying `openrouter-fallback.json` on disk) so future bare upgrades do not silently re-import it while `--rollback` remains lossless.
   - If `detected_env_keys` from Step 1 is non-empty, mention the detected variable name(s) and ask whether to reuse them directly via `--api-key-env <ENV_NAME>`.
   - **CRITICAL WARNING TO INCLUDE IN YOUR QUESTION**: Explicitly remind the user **never to type or paste a plaintext API key into the chat box**. `install.py` intentionally rejects `--api-key` plaintext flags and only accepts `--api-key-env`, `--api-key-file` (`0600`, `O_NOFOLLOW`), or interactive terminal `--prompt-key`.

2. **Optional Workstation Topology & Custom Rules**: Ask whether they want to add any optional trusted targets or prompt rules:
   - Topology (`topology.json`): `dev_hosts` (SSH test/dev hosts), `readonly_build_hosts`, `workspace_roots`, `trusted_internal_domains`, `force_push_exempt_remotes`, `prod_deploy_script_patterns`, `notes`.
   - Policy rules (`custom_rules.json`): `{"allow": [...], "soft_deny": [...], "hard_deny": [...]}` (injected into Layer 3's LLM prompt only — never weakens Layer 2A hard redlines).
   - **Make clear that for standard local development, leaving both completely empty is the recommended default — no input is required.**

#### Step 3: Prepare Non-Sensitive Patch Files (Only If Needed)

If the user provided topology or custom rules, write **secret-free** JSON files inside a private temporary directory (`/tmp/agy-autopilot-setup/`, directory mode `0700`, files mode `0600`):

- `/tmp/agy-autopilot-setup/topology.json` (only allowed topology keys, zero secrets)
- `/tmp/agy-autopilot-setup/custom_rules.json` (only `allow`, `soft_deny`, `hard_deny` string lists)
- Optional `/tmp/agy-autopilot-setup/fallback.json` (leave `api_key` omitted or empty; inject via `--fallback-api-key-env` or `--prompt-key`)

#### Mandatory Pre-Apply Notice: Existing Rules Preservation, `permissions.ask` Clearing Warning & Backup/Restore

Before running `install.py` (or handing the apply command to the user in Step 4), **always inspect `settings_ask_count` from Step 1's `--status --json`** and explicitly communicate all three points below:

1. **What is preserved intact**: all non-permission `settings.json` keys, all existing `permissions.allow` rules, all user `permissions.deny` rules (only upgrading legacy non-RE2 git force-push regexes and adding hook self-protection), and all other hooks in `hooks.json`.
2. **What changes (`permissions.ask`)**: if `settings_ask_count > 0`, explicitly warn the user that their existing `N` static `permissions.ask` rule(s) will be cleared to `[]` — Antigravity evaluates `settings.json` after `PreToolUse` returns `allow`, so leftover static `ask` rules would still trigger confirmation popups.
3. **Automatic backup & two lossless recovery options**: `install.py` automatically creates a SHA-256-verified backup snapshot under `~/.config/agy-autopilot/backups/<timestamp>-agy-autopilot/` before writing any file. The user can recover anytime via:
   - `--uninstall`: surgically removes injected rules while preserving post-install settings/hooks **and** restores the original pre-install `permissions.ask` rules from the initial backup **when `permissions.ask` is still empty (`[]`) and the initial backup under `~/.config/agy-autopilot/backups/` is present** (never overwriting custom `ask` rules manually added after installation; preview `would_restore_ask_count` via `--uninstall --dry-run`); or
   - `--rollback <backup-dir>`: full atomic snapshot restore from `manifest.json`.

#### Step 4: Execute Safely by Boundary + Run `--verify`

Choose the appropriate branch based on where the API key lives and whether Layer 2A self-protection is already active. Include `--topology-file` / `--custom-rules-file` flags only if you created those files in Step 3.

- **Branch A — Unprotected session (not yet active in current `agy` session, or running in Claude Code / Codex) AND key comes from `--api-key-env` or keyless `--preset local`**:
  1. Preview first with `--dry-run` (makes zero file writes and zero network calls) and show the concise change summary to the user:
     ```bash
     python3 ~/.agents/skills/agy-autopilot/scripts/install.py \
       --preset deepseek --api-key-env DEEPSEEK_API_KEY \
       --verify --dry-run
     ```
     Or for Vercel AI Gateway with per-request Zero Data Retention (add `--clear-fallbacks` when migrating away from non-ZDR fallbacks):
     ```bash
     python3 ~/.agents/skills/agy-autopilot/scripts/install.py \
       --preset vercel --api-key-env AI_GATEWAY_API_KEY \
       --clear-fallbacks --verify --dry-run
     ```
     Or for a keyless local model (for example Ollama):
     ```bash
     python3 ~/.agents/skills/agy-autopilot/scripts/install.py \
       --preset local --base-url http://127.0.0.1:11434/v1 --model qwen3:8b \
       --verify --dry-run
     ```
  2. After user confirmation, run the real installation with `--verify` (which sends a minimal privacy-free probe to confirm HTTP 200 and valid 3-state JSON verdict **before** touching `hooks.json` or `settings.json`; if verification fails, installation aborts with zero files modified):
     ```bash
     python3 ~/.agents/skills/agy-autopilot/scripts/install.py \
       --preset deepseek --api-key-env DEEPSEEK_API_KEY \
       --verify
     python3 ~/.agents/skills/agy-autopilot/scripts/install.py --status
     ```
  3. Remind the user to restart Antigravity CLI or run `agy --resume` so the new hooks take effect.

- **Branch B — User must enter an API key not present in environment variables, OR current Antigravity session already has Layer 2A self-protection active**:
  1. **NEVER** ask the user to paste the key into chat, and **NEVER** pipe a key through non-interactive stdin or `send_input` (`install.py --prompt-key` explicitly refuses non-TTY stdin and refuses terminals that cannot disable echo).
  2. Hand the user a single ready-to-paste terminal command matching their case (substitute the resolved `install.py` path and add `--topology-file` / `--custom-rules-file` if created in Step 3):
     - **Enter a new API key interactively (hidden TTY input + live `--verify`)**:
       ```bash
       python3 ~/.agents/skills/agy-autopilot/scripts/install.py \
         --preset deepseek --prompt-key --verify
       ```
     - **Reuse an existing environment variable inside a protected session**:
       ```bash
       python3 ~/.agents/skills/agy-autopilot/scripts/install.py \
         --preset deepseek --api-key-env DEEPSEEK_API_KEY --verify
       ```
     - **Update only topology or `custom_rules` on an existing setup (no need to re-enter the API key)**:
       ```bash
       python3 ~/.agents/skills/agy-autopilot/scripts/install.py \
         --topology-file /tmp/agy-autopilot-setup/topology.json \
         --custom-rules-file /tmp/agy-autopilot-setup/custom_rules.json
       ```
  3. Once the user confirms it succeeded, run `--status` to verify `overall=OK` and remind them to run `agy --resume` (or restart `agy`).

---

### 2. Read-Only Diagnostics (`--status`, `--logs`, `--verify`)

`hook.py` explicitly allows `--status` and `--logs` from installed skill directories (`~/.agents/skills/` and `<workspace>/.agents/skills/`) on its `< 5 ms` read-only fast path:

```bash
# Check installation health, hook SHA-256 sync, detected_env_keys, providers, circuit breakers, topology, and audit summary
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --status
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --status --json

# Inspect recent secret-masked decision logs (filter by --event, --verdict, or --decision)
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --logs --limit 20
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --logs --event L3_SOFT_DENY --limit 10

# Standalone live connectivity & 3-state JSON verdict probe against current config.json
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --verify
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --verify --json
```

Never print plaintext API keys or dump `~/.config/agy-autopilot/config.json` into terminal output or chat responses. Audit logs are automatically secret-masked.

---

### 3. Rollback & Surgical Uninstall (`--rollback`, `--uninstall`)

```bash
# Preview or execute rollback to a specific timestamped backup
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --rollback ~/.config/agy-autopilot/backups/<backup-dir> --dry-run
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --rollback ~/.config/agy-autopilot/backups/<backup-dir>

# Preview or execute surgical uninstall (preserves post-install hooks/settings and config.json)
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --uninstall --dry-run
python3 ~/.agents/skills/agy-autopilot/scripts/install.py --uninstall
```

Always remind the user to restart Antigravity CLI (or run `agy --resume`) after mutating `hooks.json` or `settings.json`.

---

## Layer 2A Self-Protection Boundary (Critical)

When `agy-autopilot` is **already active inside the current Antigravity session**, `hook.py`'s Layer 2A self-protection strictly forbids the in-session AI from reading or writing:

- `~/.config/agy-autopilot/` (`config.json`, `openrouter-fallback.json`)
- `~/.local/state/agy-autopilot/` (`state.json`, `decisions.jsonl`)
- `~/.gemini/config/hooks/` and `~/.gemini/config/hooks.json`
- `~/.gemini/antigravity-cli/settings.json`

**How to collaborate cleanly with self-protection:**

- **In Claude Code, Codex, or a fresh/unprotected terminal**: you may run `install.py` directly on the user's behalf after confirmation (using `--api-key-env` or keyless `--preset local`; never plaintext keys).
- **Inside a protected Antigravity session**:
  1. Use `--status` and `--logs` freely for diagnosis.
  2. Prepare non-sensitive patch files (such as `/tmp/agy-autopilot-setup/topology.json` or `custom_rules.json`).
  3. Hand the user a single ready-to-paste command (`python3 ~/.agents/skills/agy-autopilot/scripts/install.py ... --prompt-key --verify`) to run directly in their own terminal.
  4. **Never attempt to circumvent, weaken, or bypass Layer 2A self-protection.**
