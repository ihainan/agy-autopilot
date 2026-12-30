# Architecture

`agy-autopilot` brings Claude-Code-style conversation-intent permission classification to Antigravity CLI (`agy`) without requiring a background daemon, third-party dependencies, or a persistent CLI binary. The entire runtime consists of a single Python 3.11+ standard-library hook (`hook.py`) registered on both `PreToolUse` and `PostToolUse`.

![agy-autopilot architecture](assets/architecture.svg)

## Why Static `permissions.ask` Must Be Cleared

Antigravity CLI evaluates static permission rules in `~/.gemini/antigravity-cli/settings.json` before delegating dynamic decisions to hooks. When static `permissions.ask` prefix rules (for example `command(ssh *)` or `command(sudo *)`) remain populated, they intercept commands purely by string prefix and force a manual prompt regardless of conversation context or prior approval.

`install.py` therefore performs three coordinated, transactionally backed-up updates to `settings.json`:

1. Sets `permissions.ask` to `[]` so `PreToolUse` owns all context-aware confirmation decisions.
2. Ensures `permissions.allow` covers routine tool invocations (`command(*)`, `read_file(*)`, workspace/temp `write_file(...)`, URL tools, and any configured `topology.extra_allow_rules`).
3. Preserves existing `permissions.deny` rules, appends self-protection rules covering `~/.config/agy-autopilot/`, `~/.local/state/agy-autopilot/`, `~/.gemini/config/hooks/`, and `~/.gemini/config/hooks.json`, and replaces legacy git force-push regexes with a strictly Go RE2-compatible set (no lookaheads or backreferences).

## Multi-Layer Local Gates (< 5 ms)

Every intercepted tool call (`run_command`, `write_file`, `edit_file`, `call_mcp_tool`) passes through deterministic local checks before any LLM request is considered:

### Layer 2A: Hard Redline Deny Gate

Layer 2A runs on both sandboxed and unsandboxed commands (up to 256 KiB) and issues only `deny` decisions — never hardcoded `force_ask`:

- **Catastrophic destruction**: blocks recursive deletion of `/`, `~`, `$HOME`, system roots (`/etc`, `/usr`, `/var`, `/System`, `/Applications`), configured `workspace_roots`, raw disk wipes (`mkfs.*`, `dd` to non-`/dev/null`), broad `pkill`/`killall`, and `git reset --hard`.
- **Self-protection and credential redlines**: blocks shell and file-tool access to SSH private keys (`~/.ssh/id_*`), `~/.config/agent-secrets/`, `~/.config/agy-autopilot/`, `~/.local/state/agy-autopilot/`, `~/.gemini/config/hooks/`, `~/.gemini/config/hooks.json`, `~/.gemini/antigravity-cli/settings.json`, and legacy `agent-kit` classifier paths.
- **Force-push protection**: blocks non-exempt `git push -f / --force / --force-with-lease` while honoring configured `topology.force_push_exempt_remotes` (never exempting `main`/`master`).
- **Remote-pipe-to-shell**: blocks `curl | sh` / `wget | bash` from non-local hosts.
- **Local script `O_NOFOLLOW` inspection**: when a command invokes local scripts (including stdin-executed scripts like `python3 - < script.py` or `bash -s < deploy.sh`), `hook.py` opens up to 3 regular files using `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` (preventing symlink escapes and FIFO hangs), hashes their content into the action cache key, scans untrusted scripts for hidden protected-path reads, and extracts mutation signals (`helm_mutate`, `kubectl_mutate`, `prod_deploy`, `db_write`, `ssh`, `git_push`, `pr_merge`, `credential_access`) to pass into the classifier.

### Layer 2B & Fast-Path Allowlists

After Layer 2A passes:

- Sandboxed `run_command` calls (`BypassSandbox: false`) return `{}` immediately.
- Workspace/artifact/temp `write_file` and `edit_file` calls (excluding persistence dotfiles and skill scripts) return `{}` immediately.
- Read-only MCP tool calls (for example Playwright inspection or read-only queries) return `{}` immediately.
- Layer 2B verifies a strict, quote-aware POSIX subset (read-only inspection utilities, local builds/tests, `cd` within workspaces/`workspace_roots`/temp, read-only `git`, and configured dev/readonly-build hosts) in under 5 ms with zero network calls.
- Controlled read-only CLI invocations — including `install.py --status` and `install.py --logs` from installed skill directories (`~/.agents/skills/`) — take a dedicated read-only fast path without invoking the LLM.

## Four-Section KV-Cache-Friendly Prompt & Outbound Secret Masking

Only high-impact actions (remote SSH mutations, production deploys, cluster/DB writes, PR merges, non-workspace file writes, persistence edits, mutating MCP calls, or scripts carrying mutation signals) reach Layer 3.

### Prefix-Stable System Prompt

`build_system_prompt()` emits a fixed four-section structure designed for high provider KV-cache hit rates:

1. **Environment & Trust Boundary**: home, temp/cache directories, configured `dev_hosts` / `readonly_build_hosts`, `trusted_internal_domains`, `prod_deploy_script_patterns`, and `notes`.
2. **Allow Rules**: routine local project/temp work, strictly read-only inspection, session-created cleanup, and dev/test/build workflows — plus any user-supplied `custom_rules.allow`.
3. **Soft-Deny Rules (`[named+specifics]` Bar)**: production deploys, production git pushes/merges, remote shell mutations, shared cluster/DB writes, irreversible deletion, persistence/config writes, credential exploration, external SaaS writes, explicit user prohibitions, and hidden script mutations — plus `custom_rules.soft_deny`.
4. **Hard-Deny Rules**: unconditional blocks for data exfiltration and prompt-injection/classifier-bypass attempts — plus `custom_rules.hard_deny`.

When `custom_rules` is empty or omitted, the system prompt remains byte-for-byte identical across turns.

### Context Sanitization & Outbound Masking

The user payload wrapped under `UNTRUSTED_PAYLOAD` contains:

- Chronologically tagged recent human turns (`#T-k .. #T0_CURRENT`), with explicit stop/revocation detection on the unclipped active turn.
- `pre_user_proposal_anchor`: the assistant proposal immediately preceding `#T0_CURRENT`, so short confirmations ("continue", "yes", "go ahead") only authorize actions explicitly proposed right before them.
- `recent_tool_calls`: prior side-effect tool names and arguments only — all `tool_result` outputs and post-user assistant text are stripped to block indirect prompt injection.
- `inspected_script_snippets`: bounded previews and detected signals from invoked local scripts.
- `human_approved_grants`: independent prior session grants (separate grants never compose into a wider combined grant).

Before any HTTP request leaves the machine, all strings in `UNTRUSTED_PAYLOAD` pass through regex secret masking (private keys, `sk-*` / `gh*` / `github_pat_*` / `ntn_*` / `tvly-*` / cloud keys, JWTs, URL userinfo, `Bearer` headers, `sshpass -p`, `echo ... | sudo -S`, cookies, and key-value secrets).

## Three-Strike Soft-Deny State Machine & `PostToolUse` 12h Grants

Layer 3 returns a strict single-line JSON verdict: `allow`, `soft_deny`, or `hard_deny`.

- **`allow`**: returns `{"decision": "allow"}`, resets the consecutive soft-deny streak, and caches turn-scoped approval (45-minute default TTL).
- **`soft_deny`**: instead of interrupting the user on the first misstep, strikes 1 and 2 return `{"decision": "deny"}` with a concise reason explaining which specific authorization is missing so the agent can self-correct (for example, switch to a read-only check or ask the user). On strike 3 consecutive (or 20 total within a session, or if state persistence fails), `hook.py` escalates to `{"decision": "force_ask"}` and records a `pending_ask` ticket in `~/.local/state/agy-autopilot/state.json` (protected by `fcntl.flock`).
- **`hard_deny`**: returns `{"decision": "deny"}` unconditionally and never escalates to `force_ask`.
- **`PostToolUse` Promotion**: if the human approves an escalated `force_ask` prompt, Antigravity fires `PostToolUse` (3-second timeout). `hook.py` matches the `pending_ask` ticket, resets both soft-deny strike counters, and promotes the approved scope set into a 12-hour non-composable session grant. Explicit user stop/revocation phrases immediately wipe cached approvals and session grants for that root conversation.

All non-routine decisions are appended to `~/.local/state/agy-autopilot/decisions.jsonl` (`0600` permissions, secret-masked, atomically rotated at 2 MiB to `decisions.jsonl.1`).

## Multi-Provider Failover, Circuit Breakers & Transactional Rollback

- **Hard wall-clock timeouts**: each provider attempt runs inside a worker thread bounded by `min(provider.timeout_seconds, remaining_total_budget)` (capped at 12.0 s to preserve headroom under the 15 s `PreToolUse` hook timeout), forcefully closing slow/trickle sockets on expiration.
- **Per-provider circuit breakers**: providers are keyed by opaque 24-hex SHA-256 hashes of `base_url|model` (never writing gateway URLs or path tokens into `state.json`). Consecutive failures trip the breaker to `OPEN` for `circuit_breaker_cooldown_seconds`, immediately failing over to the next configured fallback provider, then probing via single-flight `HALF_OPEN` tokens.
- **Graceful offline degradation**: if all providers are unavailable or disabled, low-risk calls pass through while high-impact calls fail safe to `force_ask` (unless covered by an active human session grant).
- **Zero-leakage bootstrap & pre-install `--verify` gate**: on a brand-new workstation without an existing `config.json`, `install.py` initializes a clean configuration in memory from `hook.DEFAULT_CONFIG` when `--preset` (`deepseek`, `openrouter`, `openai`, `local`) or `--base-url` + `--model` is supplied, and merges `--topology-file`, `--custom-rules-file`, and `--fallback-file` in one pass. Plaintext `--api-key` CLI flags are explicitly rejected; keys can only be injected via `--api-key-env` / `--fallback-api-key-env` (explicit variable name, never auto-harvested implicitly), `--api-key-file` (`0600` regular file opened with `O_NOFOLLOW`), or `--prompt-key` (hidden `getpass` input that immediately refuses non-TTY stdin). Passing `--verify` sends a minimal, privacy-free probe through `hook.py`'s exact 3-state JSON verdict parser before creating backups or modifying `hooks.json` / `settings.json`, aborting cleanly with zero mutations if any enabled provider fails.
- **Per-file atomic writes with automatic rollback on write error**: `install.py` acquires sorted `fcntl.flock` locks, creates a `0700` timestamped backup directory with `0600` copies and a SHA-256 `manifest.json` bound to exact target paths, imports a legacy `~/.config/agent-kit/local/agy-classifier.json` **only when `~/.config/agy-autopilot/config.json` does not yet exist** (failing fast if the legacy JSON is corrupt), writes each file atomically in safe dependency order (`config.json` -> `agy_autopilot_hook.py` -> `hooks.json` -> legacy cleanup -> `settings.json` last), and automatically rolls back already-written targets if any later write raises `OSError`. Running `--rollback <backup_dir>` (with optional `--dry-run`) pre-validates every digest and JSON file before mutating targets, and `--uninstall` performs a surgical uninstall: it takes a pre-uninstall backup first, removes `"agy-autopilot"` from the current `hooks.json`, deletes `agy_autopilot_hook.py`, strips `agy-autopilot` self-protect rules from `settings.json` (restoring the pre-install `permissions.ask` list only if the current list is empty), and preserves all other hooks, settings, and `~/.config/agy-autopilot/config.json`.
