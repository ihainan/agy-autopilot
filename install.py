#!/usr/bin/env python3
"""Standalone installer, status inspector, log reader, rollback, uninstall, and privacy checker for agy-autopilot.

Zero external dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import getpass
import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import warnings
from pathlib import Path
from typing import Any

HOOK_KEY = "agy-autopilot"
LEGACY_HOOK_KEY = "agy-3layer-classifier"

PROVIDER_PRESETS: dict[str, dict[str, Any]] = {
    "deepseek": {
        "name": "deepseek",
        "base_url": "https://api.deepseek.com",
        "model": "deepseek-chat",
        "extra_body": {"thinking": {"type": "disabled"}},
        "default_key_env": "DEEPSEEK_API_KEY",
        "requires_key": True,
    },
    "openrouter": {
        "name": "openrouter",
        "base_url": "https://openrouter.ai/api/v1",
        "model": "deepseek/deepseek-chat-v3-0324",
        "extra_body": {"reasoning": {"enabled": False}},
        "default_key_env": "OPENROUTER_API_KEY",
        "requires_key": True,
    },
    "openai": {
        "name": "openai",
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4.1-mini",
        "extra_body": {},
        "default_key_env": "OPENAI_API_KEY",
        "requires_key": True,
    },
    "vercel": {
        "name": "vercel",
        "base_url": "https://ai-gateway.vercel.sh/v1",
        "model": "deepseek/deepseek-v4.1-flash",
        "extra_body": {
            "providerOptions": {"gateway": {"zeroDataRetention": True}},
            "reasoning": {"enabled": False},
        },
        "timeout_seconds": 4.5,
        "default_key_env": "AI_GATEWAY_API_KEY",
        "requires_key": True,
    },
    "local": {
        "name": "local",
        "base_url": "http://127.0.0.1:8000/v1",
        "model": "local-model",
        "extra_body": {},
        "default_key_env": "",
        "requires_key": False,
    },
}

DETECTED_ENV_KEY_CANDIDATES: tuple[str, ...] = (
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
    "OPENAI_API_KEY",
    "AI_GATEWAY_API_KEY",
    "VERCEL_API_KEY",
)

CUSTOM_RULES_KEYS: tuple[str, ...] = ("allow", "soft_deny", "hard_deny")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HOOK_MOD_CACHE: dict[str, Any] = {}

REQUIRED_HOOK_TOOLS: tuple[str, ...] = (
    "run_command",
    "write_file",
    "edit_file",
    "call_mcp_tool",
)
REQUIRED_HOOK_MATCHER = "run_command|write_file|edit_file|call_mcp_tool"

# 100% Go RE2-compatible git force-push deny rules (NO lookahead/lookbehind!)
RE2_GIT_FORCE_PUSH_DENY_RULES: tuple[str, ...] = (
    "command(regex:git push (-f|--force|--force-with-lease)$)",
    "command(regex:git push (origin|gitee|gitea|upstream)( .*)? (-f|--force|--force-with-lease)( .*)?)",
    "command(regex:git push (-f|--force|--force-with-lease) (origin|gitee|gitea|upstream)( .*)?)",
    "command(regex:git -C .+ push (-f|--force|--force-with-lease)$)",
    "command(regex:git -C .+ push (origin|gitee|gitea|upstream)( .*)? (-f|--force|--force-with-lease)( .*)?)",
    "command(regex:git -C .+ push (-f|--force|--force-with-lease) (origin|gitee|gitea|upstream)( .*)?)",
)

MANDATORY_MANIFEST_KEYS: tuple[str, ...] = ("settings_json", "hooks_json", "hook_bin")

TOPOLOGY_LIST_KEYS: tuple[str, ...] = (
    "dev_hosts",
    "readonly_build_hosts",
    "local_or_git_ssh_hosts",
    "approved_wrappers",
    "force_push_exempt_remotes",
    "prod_deploy_script_patterns",
    "trusted_internal_domains",
    "workspace_roots",
)
ALLOWED_TOPOLOGY_PATCH_KEYS: frozenset[str] = frozenset((*TOPOLOGY_LIST_KEYS, "notes"))

_RE2_FORBIDDEN_RE = re.compile(r"\(\?[=!<]|\\[1-9]")
_GIT_FORCE_FLAG_TOKEN_RE = re.compile(
    r"(?:^|[\s(|])(?:-f(?:$|\b|\*|\)|\|)|--force(?:-[a-z-]+)?(?:$|\b|\*|\)|\|))",
    re.IGNORECASE,
)
_PATH_SECRET_SEG_RE = re.compile(
    r"^(?:sk-[A-Za-z0-9_-]{6,}|(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{20,}|[0-9a-fA-F]{24,})$"
)
_URL_IN_RULE_RE = re.compile(r"https?://[^\s'\")]+")

# Inline zero-dependency secret masking patterns (no external imports)
_CN_CRED_METRIC_SUFFIX = (
    r"(?:数|数量|桶|限额|消耗|上限|预算|配额|额度|总额|余量|余额|阈值|计数|统计|单价|价格|倍率|权重|"
    r"路径|文件|目录|模块|策略|校验|管理|类型|格式|长度|规则|要求|强度|过期|有效期|超时|次数|窗口|"
    r"列表|名称|字段|参数|说明|配置|状态|版本|编号|端口|为空|不为空)"
)
_CN_CRED_VAL_CHAR = r"[^\s,，。;；'\"`)\]\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]"
_CN_CRED_SEP_VAL_CHAR = r"[^\s,，。;；'\"`)\]]"

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(sk-ant-[A-Za-z0-9_-]{8})[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(sk-proj-[A-Za-z0-9_-]{6})[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(sk-[A-Za-z0-9_-]{6})[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(tvly-[A-Za-z0-9_-]{5})[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(vck_[A-Za-z0-9_-]{5})[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{5})[A-Za-z0-9]{12,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(github_pat_[A-Za-z0-9_]{6})[A-Za-z0-9_]{14,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(ntn_[A-Za-z0-9]{5})[A-Za-z0-9]{10,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(secret_[A-Za-z0-9]{5})[A-Za-z0-9]{10,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(zgp_[A-Za-z0-9_-]{5})[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(LTAI[A-Za-z0-9]{4})[A-Za-z0-9]{8,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])(AKID[A-Za-z0-9]{4})[A-Za-z0-9]{10,}(?![A-Za-z0-9_-])"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])"
        ),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{0,15}://[^/\s:@]{1,128}:)([^/\s@]{1,256})(@)"
        ),
        r"\1***\3",
    ),
    (
        re.compile(r"(\bsshpass\s+-p\s*)(?:'[^']*'|\"[^\"]*\"|\S+)"),
        r"\1***",
    ),
    (
        re.compile(
            r"(\b(?:echo|printf)\s+)(?:-n\s+|-e\s+)?(?:'[^']*'|\"[^\"]*\"|[^\s|;]+)(\s*\|\s*sudo\b[^\n;|&]*-S)"
        ),
        r"\1***\2",
    ),
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/-]{12,}"), r"\1***"),
    (
        re.compile(
            r'(?i)("(?:[A-Za-z0-9_-]{0,48}?(?:api[_-]?key|token|secret|password|passwd|cookie|authorization|credential|private[_-]?key))"\s*:\s*")([^"\r\n]{6,})(")'
        ),
        r"\1***\3",
    ),
    (
        re.compile(r'(?i)(\bcookie\s*[:=]\s*\\?")([^"\r\n\\]{4,})(\\?")'),
        r"\1***\3",
    ),
    (
        re.compile(r"(?i)(\bcookie\s*[:=]\s*')([^'\r\n]{4,})(')"),
        r"\1***\3",
    ),
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9_-])((?:[A-Za-z0-9_-]{0,48}?(?:api[_-]?key|token|secret|password|passwd|cookie|authorization|credential|private[_-]?key))\s*[:=]\s*['\"]?)([^\s'\"&;,]{8,})"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"((?:密码|口令|令牌|密钥|秘钥)(?!\s*"
            + _CN_CRED_METRIC_SUFFIX
            + r")(?:(?!"
            + _CN_CRED_METRIC_SUFFIX
            + r")[\u4e00-\u9fff \t]){0,8}?(?:[:：=]|是|为)\s*)"
            r"(?!(?i:true|false|null|none)\b)(?!(?:~|\.\.?)/|/)(?![(\[])(?!(?i:https?|ftp|ssh|file)://)(?!--[a-z])"
            r"(?="
            + _CN_CRED_SEP_VAL_CHAR
            + r"*[A-Za-z0-9])"
            + _CN_CRED_SEP_VAL_CHAR
            + r"{3,512}"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"((?:密码|口令|令牌|密钥|秘钥)[ \t]+)"
            r"(?!(?i:true|false|null|none|is|are|and|or|for|in|on|to|of|with|by)\b)"
            r"(?!(?:~|\.\.?)/|/)(?![(\[])(?!(?i:https?|ftp|ssh|file)://)(?!--[a-z])"
            r"(?="
            + _CN_CRED_VAL_CHAR
            + r"*[A-Za-z0-9])"
            + _CN_CRED_VAL_CHAR
            + r"{4,512}"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"((?:认证|登录)[^。\r\n]{0,16}?[,，:：]\s*[A-Za-z0-9_.@-]{3,32}\s*[,，/]\s*)(?=[A-Za-z0-9!@#$%^&*_+=.-]*[A-Za-z])(?=[A-Za-z0-9!@#$%^&*_+=.-]*\d)[A-Za-z0-9!@#$%^&*_+=.-]{8,48}"
        ),
        r"\1***",
    ),
)

_SAFE_DOC_HOME_USERS: frozenset[str] = frozenset(
    {
        "user",
        "username",
        "yourname",
        "alice",
        "bob",
        "dev",
        "runner",
        "ubuntu",
        "ci",
        "demo",
        "example",
        "test",
        "fakehome",
    }
)

_PRIVACY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("api_key_sk", re.compile(r"(?<![A-Za-z0-9])sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}")),
    ("api_key_tvly", re.compile(r"(?<![A-Za-z0-9])tvly-[A-Za-z0-9_-]{13,}")),
    ("api_key_vck", re.compile(r"(?<![A-Za-z0-9])vck_[A-Za-z0-9_-]{17,}")),
    (
        "github_token",
        re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{17,}|github_pat_[A-Za-z0-9_]{20,})"),
    ),
    ("notion_token", re.compile(r"(?<![A-Za-z0-9])ntn_[A-Za-z0-9]{15,}")),
    ("zgp_token", re.compile(r"(?<![A-Za-z0-9])zgp_[A-Za-z0-9_-]{13,}")),
    ("cloud_key", re.compile(r"(?<![A-Za-z0-9])(?:LTAI[A-Za-z0-9]{12,}|AKID[A-Za-z0-9]{14,})")),
    (
        "jwt_token",
        re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}"),
    ),
    (
        "private_ip",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
    ("personal_home_path", re.compile(r"(?:/home|/Users)/([A-Za-z0-9._-]+)")),
)


def mask_secrets(text: str) -> str:
    """Redact API keys, tokens, credentials, and private keys by shape."""
    if not text:
        return text
    out = text
    for pat, repl in SECRET_PATTERNS:
        p_str = pat.pattern
        if "PRIVATE KEY" in p_str and "PRIVATE KEY" not in out:
            continue
        if "://" in p_str and "://" not in out:
            continue
        if "sshpass" in p_str and "sshpass" not in out:
            continue
        if "sudo" in p_str and "sudo" not in out:
            continue
        if "eyJ" in p_str and "eyJ" not in out:
            continue
        out = pat.sub(repl, out)
    return out


def make_provider_id(base_url: str, model: str) -> str:
    """Opaque SHA-256 prefix matching `hook.make_provider_id`."""
    b = str(base_url or "").strip().rstrip("/")
    m = str(model or "deepseek-flash").strip() or "deepseek-flash"
    return hashlib.sha256(f"{b}|{m}".encode("utf-8")).hexdigest()[:24]


def _is_venv_python_path(path_str: str) -> bool:
    norm = os.path.normpath(path_str).replace("\\", "/")
    return any(seg in norm for seg in ("/.venv/", "/venv/", "/virtualenv/"))


def _select_stable_python(preferred: str | None = None) -> str:
    """Choose a stable non-venv Python 3 executable across PATH and standard system paths."""
    if preferred:
        return preferred
    candidates: list[str] = []
    for dir_s in os.environ.get("PATH", "").split(os.pathsep):
        if not dir_s:
            continue
        cand = os.path.join(dir_s, "python3")
        if cand not in candidates:
            candidates.append(cand)
    for sys_cand in ("/usr/bin/python3", "/opt/homebrew/bin/python3", "/usr/local/bin/python3"):
        if sys_cand not in candidates:
            candidates.append(sys_cand)

    for cand in candidates:
        if not (os.path.isfile(cand) and os.access(cand, os.X_OK)):
            continue
        if _is_venv_python_path(cand):
            continue
        return cand

    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    if not in_venv and sys.executable and not _is_venv_python_path(sys.executable):
        return sys.executable
    return shutil.which("python3") or sys.executable or "python3"


def default_hook_src_path() -> Path:
    return Path(__file__).resolve().with_name("hook.py")


def _resolve_config_dir_arg(
    home: Path, config_dir: Path | None, local_dir: Path | None
) -> Path:
    if config_dir is not None:
        return config_dir.expanduser().resolve()
    if local_dir is not None:
        return local_dir.expanduser().resolve()
    return home.expanduser().resolve() / ".config" / "agy-autopilot"


def _should_honor_env(resolved_home: Path, honor_env: bool | None) -> bool:
    if honor_env is not None:
        return honor_env
    env_home = (
        os.environ.get("AGY_AUTOPILOT_HOME", "").strip()
        or os.environ.get("AGY_CLASSIFIER_HOME", "").strip()
    )
    default_env_home = (
        Path(env_home).expanduser().resolve() if env_home else Path.home().resolve()
    )
    return resolved_home == Path.home().resolve() or resolved_home == default_env_home


def default_paths_for_home(
    home: Path,
    config_dir: Path | None = None,
    *,
    local_dir: Path | None = None,
    honor_env: bool | None = None,
) -> dict[str, Path]:
    resolved_home = home.expanduser().resolve()
    resolved_cfg_dir = _resolve_config_dir_arg(resolved_home, config_dir, local_dir)
    classifier_config_path = resolved_cfg_dir / "config.json"
    state_dir = resolved_home / ".local" / "state" / "agy-autopilot"
    state_path = state_dir / "state.json"
    audit_log_path = state_dir / "decisions.jsonl"

    use_env = _should_honor_env(resolved_home, honor_env)
    if use_env:
        if config_dir is None and local_dir is None:
            env_cfg = (
                os.environ.get("AGY_AUTOPILOT_CONFIG", "").strip()
                or os.environ.get("AGY_CLASSIFIER_CONFIG", "").strip()
            )
            if env_cfg:
                classifier_config_path = Path(os.path.realpath(os.path.expanduser(env_cfg)))
        env_st = (
            os.environ.get("AGY_AUTOPILOT_STATE", "").strip()
            or os.environ.get("AGY_CLASSIFIER_STATE", "").strip()
        )
        if env_st:
            state_path = Path(os.path.realpath(os.path.expanduser(env_st)))
            audit_log_path = state_path.parent / "decisions.jsonl"
        env_audit = (
            os.environ.get("AGY_AUTOPILOT_AUDIT_LOG", "").strip()
            or os.environ.get("AGY_CLASSIFIER_AUDIT_LOG", "").strip()
        )
        if env_audit:
            audit_log_path = Path(os.path.realpath(os.path.expanduser(env_audit)))

    return {
        "home": resolved_home,
        "config_dir": resolved_cfg_dir,
        "local_dir": resolved_cfg_dir,
        "settings_path": resolved_home / ".gemini" / "antigravity-cli" / "settings.json",
        "hooks_json_path": resolved_home / ".gemini" / "config" / "hooks.json",
        "hook_bin_path": resolved_home / ".gemini" / "config" / "hooks" / "agy_autopilot_hook.py",
        "legacy_hook_bin_path": resolved_home / ".gemini" / "config" / "hooks" / "classifier_hook.py",
        "hook_src_path": default_hook_src_path(),
        "classifier_config_path": classifier_config_path,
        "openrouter_fallback_path": resolved_cfg_dir / "openrouter-fallback.json",
        "legacy_classifier_config_path": resolved_home
        / ".config"
        / "agent-kit"
        / "local"
        / "agy-classifier.json",
        "state_path": state_path,
        "audit_log_path": audit_log_path,
        "backup_root": resolved_cfg_dir / "backups",
    }


def _dedup_preserve_order(items: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def build_required_allow_rules(
    home: Path, extra_allow_rules: list[str] | None = None
) -> tuple[str, ...]:
    home_s = os.path.normpath(str(home))
    rules: list[str] = [
        "command(*)",
        "read_file(*)",
    ]
    if (home / "shared").exists():
        rules.append(f"write_file({home_s}/shared/)")
    rules.extend(
        [
            f"write_file({home_s}/tmp/)",
            f"write_file({home_s}/.agent-kit/)",
            f"write_file({home_s}/.agents/)",
            "write_file(/tmp/)",
            "read_url(*)",
            "execute_url(*)",
        ]
    )
    if isinstance(extra_allow_rules, list):
        for r in extra_allow_rules:
            if isinstance(r, str) and r.strip():
                rules.append(r.strip())
    return tuple(_dedup_preserve_order(rules))


def build_self_protect_deny_rules(
    home: Path,
    config_dir: Path | None = None,
    *,
    local_dir: Path | None = None,
) -> tuple[str, ...]:
    home_s = os.path.normpath(str(home))
    cfg_p = (
        config_dir
        if config_dir is not None
        else (local_dir if local_dir is not None else home / ".config" / "agy-autopilot")
    )
    cfg_s = os.path.normpath(str(cfg_p))
    rules: list[str] = [
        f"read_file({cfg_s}/)",
        f"write_file({cfg_s}/)",
        f"read_file({cfg_s}/config.json)",
        f"write_file({cfg_s}/config.json)",
        f"read_file({cfg_s}/openrouter-fallback.json)",
        f"write_file({cfg_s}/openrouter-fallback.json)",
        f"read_file({home_s}/.local/state/agy-autopilot/)",
        f"write_file({home_s}/.local/state/agy-autopilot/)",
        f"read_file({home_s}/.gemini/config/hooks/)",
        f"write_file({home_s}/.gemini/config/hooks/)",
        f"read_file({home_s}/.gemini/config/hooks.json)",
        f"write_file({home_s}/.gemini/config/hooks.json)",
    ]
    legacy_local = home / ".config" / "agent-kit" / "local"
    if legacy_local.exists():
        legacy_s = os.path.normpath(str(legacy_local))
        rules.extend(
            [
                f"read_file({legacy_s}/agy-classifier.json)",
                f"write_file({legacy_s}/agy-classifier.json)",
                f"read_file({legacy_s}/agy-openrouter-fallback.json)",
                f"write_file({legacy_s}/agy-openrouter-fallback.json)",
            ]
        )
    legacy_state = home / "tmp" / "agy-hook-state"
    if legacy_state.exists():
        rules.extend(
            [
                f"read_file({home_s}/tmp/agy-hook-state/)",
                f"write_file({home_s}/tmp/agy-hook-state/)",
            ]
        )
    return tuple(_dedup_preserve_order(rules))


class InstallerLock:
    """Exclusive fcntl.flock on backup_root and target settings dir locks (deadlock-safe sorted order)."""

    def __init__(self, backup_root: Path, settings_path: Path | None = None) -> None:
        raw_paths = [backup_root / ".installer.lock"]
        if settings_path is not None:
            raw_paths.append(settings_path.parent / ".agy-autopilot-installer.lock")
        dedup: dict[str, Path] = {}
        for p in raw_paths:
            key = os.path.abspath(str(p))
            dedup[key] = p
        self.lock_paths = [dedup[k] for k in sorted(dedup.keys())]
        self._fds: list[int] = []

    def __enter__(self) -> InstallerLock:
        try:
            for lp in self.lock_paths:
                lp.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                fd = os.open(str(lp), os.O_CREAT | os.O_RDWR, 0o600)
                self._fds.append(fd)
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                fcntl.flock(fd, fcntl.LOCK_EX)
            return self
        except Exception:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        while self._fds:
            fd = self._fds.pop()
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_re2_regex(pattern: str) -> None:
    """Validate that `pattern` is valid Go RE2 syntax (no lookarounds/backrefs)."""
    if _RE2_FORBIDDEN_RE.search(pattern):
        raise ValueError(f"Unsupported non-RE2 regex construct in pattern: {pattern!r}")
    re.compile(pattern)


def validate_deny_rules_re2(deny_rules: list[str]) -> None:
    prefix = "command(regex:"
    for rule in deny_rules:
        if isinstance(rule, str) and rule.startswith(prefix) and rule.endswith(")"):
            pat = rule[len(prefix) : -1]
            validate_re2_regex(pat)


def _is_git_force_push_deny_rule(rule: str) -> bool:
    """Detect ONLY genuine git push force-flag rules (never `--follow-tags`!)."""
    if not isinstance(rule, str) or not rule.startswith("command("):
        return False
    low = rule.lower()
    if "git" not in low or "push" not in low:
        return False
    inner = rule[len("command(") : -1] if rule.endswith(")") else rule
    if inner.startswith("regex:"):
        inner = inner[len("regex:") :]
    return bool(_GIT_FORCE_FLAG_TOKEN_RE.search(inner))


def _extract_extra_allow_rules(cfg_data: Any) -> list[str]:
    if not isinstance(cfg_data, dict):
        return []
    topo = cfg_data.get("topology")
    if not isinstance(topo, dict):
        return []
    raw = topo.get("extra_allow_rules")
    if not isinstance(raw, list):
        return []
    return [r.strip() for r in raw if isinstance(r, str) and r.strip()]


def build_updated_settings(
    settings_data: dict[str, Any],
    *,
    home: Path | None = None,
    config_dir: Path | None = None,
    local_dir: Path | None = None,
    extra_allow_rules: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (new_settings_dict, net_change_summary) without mutating caller's dict."""
    resolved_home = home if home is not None else Path.home()
    resolved_cfg = (
        config_dir
        if config_dir is not None
        else (local_dir if local_dir is not None else resolved_home / ".config" / "agy-autopilot")
    )

    new_settings = json.loads(json.dumps(settings_data))
    perms = new_settings.setdefault("permissions", {})
    if not isinstance(perms, dict):
        perms = {}
        new_settings["permissions"] = perms

    old_ask = list(perms.get("ask", [])) if isinstance(perms.get("ask"), list) else []
    old_allow = _dedup_preserve_order(
        [r for r in perms.get("allow", []) if isinstance(r, str)]
        if isinstance(perms.get("allow"), list)
        else []
    )
    old_deny = _dedup_preserve_order(
        [r for r in perms.get("deny", []) if isinstance(r, str)]
        if isinstance(perms.get("deny"), list)
        else []
    )

    required_allow = build_required_allow_rules(resolved_home, extra_allow_rules)
    self_protect_deny = build_self_protect_deny_rules(resolved_home, resolved_cfg)

    # 1. Empty static `ask` rules so PreToolUse hook owns intent decisions
    perms["ask"] = []

    # 2. Deduplicated allow list with all required rules
    new_allow = _dedup_preserve_order(old_allow + list(required_allow))
    perms["allow"] = new_allow

    # 3. Preserve non-force-push deny rules, replace legacy git force-push rules with RE2-safe set
    new_deny_base = [r for r in old_deny if not _is_git_force_push_deny_rule(r)]
    new_deny = _dedup_preserve_order(
        new_deny_base + list(self_protect_deny) + list(RE2_GIT_FORCE_PUSH_DENY_RULES)
    )
    validate_deny_rules_re2(new_deny)
    perms["deny"] = new_deny

    old_allow_set = set(old_allow)
    new_allow_set = set(new_allow)
    old_deny_set = set(old_deny)
    new_deny_set = set(new_deny)

    added_allow = [r for r in new_allow if r not in old_allow_set]
    removed_allow = [r for r in old_allow if r not in new_allow_set]
    added_deny = [r for r in new_deny if r not in old_deny_set]
    removed_deny = [r for r in old_deny if r not in new_deny_set]

    summary = {
        "ask_count_before": len(old_ask),
        "ask_count_after": 0,
        "allow_count_before": len(old_allow),
        "allow_count_after": len(new_allow),
        "added_allow": [_sanitize_rule_str(r) for r in added_allow],
        "added_allow_count": len(added_allow),
        "removed_allow_count": len(removed_allow),
        "deny_count_before": len(old_deny),
        "deny_count_after": len(new_deny),
        "added_deny_count": len(added_deny),
        "removed_deny_count": len(removed_deny),
    }
    return new_settings, summary


def build_updated_hooks(
    hooks_data: dict[str, Any],
    hook_bin_path: Path,
    *,
    python_bin: str | None = None,
    home: Path | None = None,
    config_dir: Path | None = None,
    local_dir: Path | None = None,
    classifier_config_path: Path | None = None,
    state_path: Path | None = None,
    audit_log_path: Path | None = None,
) -> dict[str, Any]:
    """Preserve existing hooks, remove legacy command-guard & agy-3layer-classifier, register agy-autopilot."""
    new_hooks = json.loads(json.dumps(hooks_data))
    new_hooks.pop("command-guard", None)
    new_hooks.pop(LEGACY_HOOK_KEY, None)
    py_exe = _select_stable_python(python_bin)
    base_cmd = f"{shlex.quote(py_exe)} -B {shlex.quote(str(hook_bin_path))}"

    default_home = Path.home().resolve()
    resolved_home = home.expanduser().resolve() if home is not None else default_home
    default_cfg = (resolved_home / ".config" / "agy-autopilot" / "config.json").resolve()
    resolved_cfg = (
        classifier_config_path.expanduser().resolve()
        if classifier_config_path is not None
        else (_resolve_config_dir_arg(resolved_home, config_dir, local_dir) / "config.json").resolve()
    )
    default_state = (resolved_home / ".local" / "state" / "agy-autopilot" / "state.json").resolve()
    resolved_state = state_path.expanduser().resolve() if state_path is not None else default_state
    default_audit = (resolved_state.parent / "decisions.jsonl").resolve()
    resolved_audit = audit_log_path.expanduser().resolve() if audit_log_path is not None else default_audit

    if (
        resolved_home != default_home
        or resolved_cfg != default_cfg
        or resolved_state != default_state
        or resolved_audit != default_audit
    ):
        env_parts = [
            f"AGY_AUTOPILOT_HOME={shlex.quote(str(resolved_home))}",
            f"AGY_AUTOPILOT_CONFIG={shlex.quote(str(resolved_cfg))}",
            f"AGY_AUTOPILOT_STATE={shlex.quote(str(resolved_state))}",
        ]
        if resolved_audit != default_audit:
            env_parts.append(f"AGY_AUTOPILOT_AUDIT_LOG={shlex.quote(str(resolved_audit))}")
        hook_cmd = f"env {' '.join(env_parts)} {base_cmd}"
    else:
        hook_cmd = base_cmd

    new_hooks[HOOK_KEY] = {
        "enabled": True,
        "PreToolUse": [
            {
                "matcher": REQUIRED_HOOK_MATCHER,
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_cmd,
                        "timeout": 15,
                    }
                ],
            }
        ],
        "PostToolUse": [
            {
                "matcher": REQUIRED_HOOK_MATCHER,
                "hooks": [
                    {
                        "type": "command",
                        "command": hook_cmd,
                        "timeout": 3,
                    }
                ],
            }
        ],
    }
    return new_hooks


def _sanitize_url_for_summary(raw_url: str) -> str:
    """Strip userinfo, query, fragment, and redact secret-like path segments."""
    parts = urllib.parse.urlsplit(str(raw_url or "").strip())
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    redacted_segs: list[str] = []
    for seg in parts.path.split("/"):
        if not seg:
            redacted_segs.append(seg)
            continue
        masked_seg = mask_secrets(seg)
        if masked_seg != seg or _PATH_SECRET_SEG_RE.match(seg):
            redacted_segs.append("***")
        else:
            redacted_segs.append(seg)
    clean_path = "/".join(redacted_segs)
    return mask_secrets(urllib.parse.urlunsplit((parts.scheme, netloc, clean_path, "", "")))


def _sanitize_rule_str(rule: str) -> str:
    """Sanitize URLs (userinfo/query/path tokens) and secrets inside permission rule strings."""
    cleaned = _URL_IN_RULE_RE.sub(lambda m: _sanitize_url_for_summary(m.group(0)), rule)
    return mask_secrets(cleaned)


def _merge_fallback_entry(
    existing: dict[str, Any] | None,
    fb_explicit: dict[str, Any],
    fb_defaults: dict[str, Any],
    *,
    explicit_enabled: bool | None = None,
) -> dict[str, Any]:
    """Merge explicit fallback fields onto an existing entry (preserving tuned params) and fill missing defaults."""
    merged: dict[str, Any] = json.loads(json.dumps(existing)) if isinstance(existing, dict) else {}
    for k, v in fb_explicit.items():
        merged[k] = json.loads(json.dumps(v)) if isinstance(v, (dict, list)) else v
    for k, v in fb_defaults.items():
        if k not in merged:
            merged[k] = json.loads(json.dumps(v)) if isinstance(v, (dict, list)) else v
    if explicit_enabled is not None:
        merged["enabled"] = explicit_enabled
    elif isinstance(existing, dict):
        merged["enabled"] = existing.get("enabled", True) is not False
    else:
        merged["enabled"] = True
    return merged


def _upsert_provider_list(
    entries: list[Any],
    fb_explicit: dict[str, Any],
    fb_defaults: dict[str, Any],
    fb_name: str,
    base_url: str,
    model: str,
    *,
    explicit_enabled: bool | None = None,
    protect_primary: bool = False,
) -> tuple[list[dict[str, Any]], bool]:
    updated: list[dict[str, Any]] = []
    replaced = False
    effective_enabled = True if explicit_enabled is None else explicit_enabled
    for idx, item in enumerate(entries):
        if not isinstance(item, dict):
            continue
        item_name = str(item.get("name", "")).strip()
        if protect_primary and idx == 0 and item_name not in ("", fb_name):
            updated.append(item)
            continue
        same_target = item_name == fb_name or (
            str(item.get("base_url", "")).strip().rstrip("/") == base_url.rstrip("/")
            and str(item.get("model", "")).strip() == model
        )
        if same_target:
            if not replaced:
                merged_entry = _merge_fallback_entry(
                    item, fb_explicit, fb_defaults, explicit_enabled=explicit_enabled
                )
                effective_enabled = merged_entry["enabled"]
                updated.append(merged_entry)
                replaced = True
        else:
            updated.append(item)
    if not replaced:
        new_entry = _merge_fallback_entry(
            None, fb_explicit, fb_defaults, explicit_enabled=explicit_enabled
        )
        effective_enabled = new_entry["enabled"]
        updated.append(new_entry)
    return updated, effective_enabled


def build_updated_classifier_config(
    cfg_data: dict[str, Any], fb_data: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Upsert fallback provider into classifier config without exposing api_key or clobbering tuned params."""
    if not isinstance(fb_data, dict):
        raise ValueError("Fallback provider config must be a JSON object")
    base_url = str(fb_data.get("base_url", "") or "").strip()
    model = str(fb_data.get("model", "") or "").strip()
    api_key = str(fb_data.get("api_key", "") or "")
    if not base_url or not model:
        raise ValueError("Fallback provider config missing required base_url or model")

    new_cfg = json.loads(json.dumps(cfg_data))
    new_cfg.setdefault("timeout_seconds", 3.2)
    new_cfg.setdefault("total_timeout_seconds", 8.5)
    new_cfg.setdefault("max_tokens", 224)
    new_cfg.setdefault("cache_ttl_seconds", 2700)

    fb_name = str(fb_data.get("name", "") or "openrouter-fallback").strip() or "openrouter-fallback"
    explicit_enabled: bool | None = (
        fb_data["enabled"] is not False if "enabled" in fb_data else None
    )
    fb_defaults: dict[str, Any] = {
        "enabled": True,
        "name": fb_name,
        "base_url": base_url,
        "api_key": api_key,
        "model": model,
        "timeout_seconds": 4.5,
        "max_tokens": 224,
        "temperature": 0,
        "response_json_mode": True,
        "bypass_env_proxy": True,
        "extra_body": {"reasoning": {"enabled": False}},
    }
    fb_explicit: dict[str, Any] = {
        "name": fb_name,
        "base_url": base_url,
        "model": model,
    }
    if "api_key" in fb_data:
        fb_explicit["api_key"] = api_key
    for opt_key in (
        "timeout_seconds",
        "max_tokens",
        "temperature",
        "response_json_mode",
        "bypass_env_proxy",
    ):
        if opt_key in fb_data:
            fb_explicit[opt_key] = fb_data[opt_key]
    if "extra_body" in fb_data and isinstance(fb_data.get("extra_body"), dict):
        fb_explicit["extra_body"] = dict(fb_data["extra_body"])

    existing_fbs = new_cfg.get("fallback_providers")
    if not isinstance(existing_fbs, list):
        existing_fbs = []
    existing_provs = new_cfg.get("providers") if isinstance(new_cfg.get("providers"), list) else []

    new_endpoint = (base_url.rstrip("/"), model)
    for item in existing_fbs:
        if not isinstance(item, dict):
            continue
        if str(item.get("name", "")).strip() == fb_name and item.get("enabled") is False:
            old_ep = (
                str(item.get("base_url", "")).strip().rstrip("/"),
                str(item.get("model", "")).strip(),
            )
            if old_ep[0] and old_ep != new_endpoint:
                for p_item in existing_provs:
                    if not isinstance(p_item, dict):
                        continue
                    p_ep = (
                        str(p_item.get("base_url", "")).strip().rstrip("/"),
                        str(p_item.get("model", "")).strip(),
                    )
                    if p_ep == old_ep:
                        p_item["enabled"] = False

    effective_explicit = explicit_enabled
    if effective_explicit is None:
        for lst in (existing_fbs, existing_provs):
            for item in lst:
                if not isinstance(item, dict):
                    continue
                same_target = str(item.get("name", "")).strip() == fb_name or (
                    str(item.get("base_url", "")).strip().rstrip("/") == base_url.rstrip("/")
                    and str(item.get("model", "")).strip() == model
                )
                if same_target and item.get("enabled") is False:
                    effective_explicit = False
                    break
            if effective_explicit is False:
                break

    updated_fbs, eff_fb_enabled = _upsert_provider_list(
        existing_fbs,
        fb_explicit,
        fb_defaults,
        fb_name,
        base_url,
        model,
        explicit_enabled=effective_explicit,
        protect_primary=False,
    )
    new_cfg["fallback_providers"] = updated_fbs

    if isinstance(new_cfg.get("providers"), list) and len(new_cfg["providers"]) > 0:
        synced_fb = fb_explicit
        for item in updated_fbs:
            if str(item.get("name", "")).strip() == fb_name or (
                str(item.get("base_url", "")).strip().rstrip("/") == base_url.rstrip("/")
                and str(item.get("model", "")).strip() == model
            ):
                synced_fb = dict(item)
                break
        new_cfg["providers"], _ = _upsert_provider_list(
            new_cfg["providers"],
            synced_fb,
            fb_defaults,
            fb_name,
            base_url,
            model,
            explicit_enabled=effective_explicit,
            protect_primary=True,
        )

    safe_summary = {
        "merged": True,
        "fallback_name": fb_name,
        "fallback_enabled": eff_fb_enabled,
        "fallback_base_url": _sanitize_url_for_summary(base_url),
        "fallback_model": model,
        "fallback_count": len(updated_fbs),
        "has_api_key": bool(api_key),
    }
    return new_cfg, safe_summary


def _clean_topo_str_list(val: Any) -> list[str]:
    if not isinstance(val, list):
        return []
    return _dedup_preserve_order([s.strip() for s in val if isinstance(s, str) and s.strip()])


def _build_topology_summary(cfg_data: dict[str, Any] | None) -> dict[str, Any]:
    topo = (
        cfg_data.get("topology")
        if isinstance(cfg_data, dict) and isinstance(cfg_data.get("topology"), dict)
        else {}
    )
    return {
        "dev_hosts_count": len(_clean_topo_str_list(topo.get("dev_hosts"))),
        "readonly_build_hosts_count": len(_clean_topo_str_list(topo.get("readonly_build_hosts"))),
        "trusted_internal_domains_count": len(
            _clean_topo_str_list(topo.get("trusted_internal_domains"))
        ),
        "force_push_exempt_remotes": _clean_topo_str_list(
            topo.get("force_push_exempt_remotes")
        ),
    }


def merge_topology_into_classifier_config(
    cfg_data: dict[str, Any], topo_patch: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate and merge topology fields into classifier config without exposing or mutating secrets."""
    if not isinstance(cfg_data, dict):
        raise ValueError("Classifier config root must be a JSON object")
    if not isinstance(topo_patch, dict):
        raise ValueError("Topology patch must be a JSON object")

    if "topology" in topo_patch:
        if set(topo_patch.keys()) != {"topology"} or not isinstance(
            topo_patch["topology"], dict
        ):
            raise ValueError(
                "Invalid topology patch: 'topology' wrapper must be a JSON object with no sibling keys"
            )
        raw_patch = topo_patch["topology"]
    else:
        raw_patch = topo_patch

    validated: dict[str, Any] = {}
    for key, val in raw_patch.items():
        if key not in ALLOWED_TOPOLOGY_PATCH_KEYS:
            raise ValueError(f"Unsupported topology field: {key!r}")
        if key == "notes":
            if not isinstance(val, str):
                raise ValueError("Topology field 'notes' must be a string")
            validated["notes"] = val.strip()
        else:
            if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
                raise ValueError(f"Topology field {key!r} must be a list of strings")
            validated[key] = _dedup_preserve_order(
                [item.strip() for item in val if item.strip()]
            )

    new_cfg = json.loads(json.dumps(cfg_data))
    existing_topo = new_cfg.get("topology")
    merged_topo: dict[str, Any] = (
        dict(existing_topo) if isinstance(existing_topo, dict) else {}
    )
    for key, val in validated.items():
        merged_topo[key] = val
    new_cfg["topology"] = merged_topo

    summary = _build_topology_summary(new_cfg)
    summary["merged"] = True
    summary["updated_keys"] = sorted(validated.keys())
    return new_cfg, summary


class ProviderVerificationError(RuntimeError):
    """Raised when pre-install --verify fails against one or more enabled providers."""

    def __init__(self, result: dict[str, Any], message: str | None = None) -> None:
        self.result = result
        if message is None:
            errs = [
                f"{p.get('name', 'provider')}: {p.get('error') or 'verification failed'}"
                for p in result.get("providers", [])
                if not p.get("ok")
            ]
            detail = "; ".join(errs) if errs else str(result.get("error") or "verification failed")
            message = f"Provider verification failed: {detail}"
        super().__init__(message)


def _load_hook_module(hook_src_path: Path | None = None) -> Any:
    """Dynamically load sibling hook.py without writing __pycache__ bytecode."""
    src = (hook_src_path if hook_src_path is not None else default_hook_src_path()).resolve()
    key = str(src)
    cached = _HOOK_MOD_CACHE.get(key)
    if cached is not None:
        return cached
    existing_hook = sys.modules.get("hook")
    existing_file = getattr(existing_hook, "__file__", None) if existing_hook is not None else None
    if existing_file and Path(existing_file).resolve() == src:
        _HOOK_MOD_CACHE[key] = existing_hook
        return existing_hook
    if not src.is_file():
        raise FileNotFoundError(f"Hook source missing: {src}")
    mod_name = f"_agy_autopilot_hook_{hashlib.sha256(key.encode('utf-8')).hexdigest()[:12]}"
    spec = importlib.util.spec_from_file_location(mod_name, str(src))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load hook module from {src}")
    mod = importlib.util.module_from_spec(spec)
    prev_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(mod_name, None)
        raise
    finally:
        sys.dont_write_bytecode = prev_dont_write
    _HOOK_MOD_CACHE[key] = mod
    return mod


def _detect_env_keys() -> list[str]:
    """Return names (never values) of known provider API key env vars currently set."""
    return [k for k in DETECTED_ENV_KEY_CANDIDATES if os.environ.get(k, "").strip()]


def _validate_base_url(raw_url: str) -> str:
    cleaned = str(raw_url or "").strip()
    parts = urllib.parse.urlsplit(cleaned)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(
            "Invalid --base-url: must be an http:// or https:// URL with a hostname."
        )
    return cleaned


def _resolve_api_key_from_env(env_name: str, *, flag_name: str = "--api-key-env") -> str:
    name = str(env_name or "").strip()
    if not name or not _ENV_VAR_NAME_RE.match(name):
        raise ValueError(
            f"Invalid environment variable name for {flag_name} "
            "(pass the variable name such as DEEPSEEK_API_KEY, not a plaintext key)."
        )
    val = os.environ.get(name, "").strip()
    if not val:
        raise ValueError(f"Environment variable {name!r} is not set or empty.")
    return val


def _read_api_key_from_file(path: Path) -> str:
    """Read a single-line API key from a 0600 regular file using O_NOFOLLOW."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"API key file not found: {path}") from exc
    except OSError as exc:
        raise ValueError(
            f"Unable to securely open API key file (symlinks are refused): {path}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"API key file must be a regular file: {path}")
        mode = stat.S_IMODE(st.st_mode)
        if (mode & 0o077) != 0:
            raise ValueError(
                f"API key file permissions too open ({oct(mode)}, expected 0600): {path}"
            )
        raw = os.read(fd, 8192)
    finally:
        os.close(fd)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"API key file must be UTF-8 text: {path}") from exc
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise ValueError(
            f"API key file must contain exactly one non-empty line: {path}"
        )
    return lines[0]


def merge_custom_rules_into_classifier_config(
    cfg_data: dict[str, Any], rules_patch: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate and merge custom_rules ({allow, soft_deny, hard_deny}) into classifier config."""
    if not isinstance(cfg_data, dict):
        raise ValueError("Classifier config root must be a JSON object")
    if not isinstance(rules_patch, dict):
        raise ValueError("Custom rules file must contain a JSON object")

    validated: dict[str, list[str]] = {}
    for key, val in rules_patch.items():
        if key not in CUSTOM_RULES_KEYS:
            raise ValueError(
                f"Unsupported custom_rules field: {key!r} "
                "(allowed keys: allow, soft_deny, hard_deny)"
            )
        if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
            raise ValueError(f"custom_rules.{key} must be a list of strings")
        validated[key] = _dedup_preserve_order(
            [item.strip() for item in val if item.strip()]
        )

    new_cfg = json.loads(json.dumps(cfg_data))
    existing_raw = new_cfg.get("custom_rules")
    merged: dict[str, list[str]] = {k: [] for k in CUSTOM_RULES_KEYS}
    if isinstance(existing_raw, dict):
        for k in CUSTOM_RULES_KEYS:
            ev = existing_raw.get(k)
            if isinstance(ev, list):
                merged[k] = _dedup_preserve_order(
                    [item.strip() for item in ev if isinstance(item, str) and item.strip()]
                )
    for k, v in validated.items():
        merged[k] = v
    new_cfg["custom_rules"] = merged

    summary = {
        "merged": True,
        "updated_sections": sorted(validated.keys()),
        "counts": {k: len(merged[k]) for k in CUSTOM_RULES_KEYS},
    }
    return new_cfg, summary


def _bootstrap_default_config(
    *, hook_src_path: Path, keep_default_extra_body: bool
) -> dict[str, Any]:
    hook_mod = _load_hook_module(hook_src_path)
    cfg = json.loads(json.dumps(hook_mod.DEFAULT_CONFIG))
    cfg["topology"] = {}
    cfg["custom_rules"] = {"allow": [], "soft_deny": [], "hard_deny": []}
    cfg["fallback_providers"] = []
    if not keep_default_extra_body:
        cfg["extra_body"] = {}
    return cfg


def _normalize_url_for_compare(raw_url: str) -> str:
    return str(raw_url or "").strip().rstrip("/").lower()


def _get_existing_primary_base_url(cfg_data: dict[str, Any] | None) -> str:
    if not isinstance(cfg_data, dict):
        return ""
    provs = cfg_data.get("providers")
    if isinstance(provs, list) and len(provs) > 0 and isinstance(provs[0], dict):
        p0_url = str(provs[0].get("base_url", "") or "").strip()
        if p0_url:
            return _normalize_url_for_compare(p0_url)
    return _normalize_url_for_compare(str(cfg_data.get("base_url", "") or ""))


def _prompt_secret_tty(prompt: str) -> str:
    """Prompt for a secret with hidden echo; abort if terminal would fall back to plaintext."""
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt).strip()
        except getpass.GetPassWarning as exc:
            raise RuntimeError(
                "Terminal cannot disable echo for hidden API key entry; refusing to fall back to plaintext input."
            ) from exc


def _apply_primary_provider_options(
    cfg_data: dict[str, Any],
    *,
    preset: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    initialized_new: bool = False,
    dry_run: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Apply preset, base_url, model, and api_key to primary provider without exposing api_key."""
    if preset is not None and preset not in PROVIDER_PRESETS:
        raise ValueError(
            f"Unknown preset {preset!r} (choose from: {', '.join(PROVIDER_PRESETS.keys())})"
        )
    cleaned_url = _validate_base_url(base_url) if base_url is not None else None
    cleaned_model: str | None = None
    if model is not None:
        cleaned_model = str(model).strip()
        if not cleaned_model:
            raise ValueError("--model must be a non-empty string.")

    new_cfg = json.loads(json.dumps(cfg_data))
    new_cfg.setdefault("enabled", True)

    old_base_norm = "" if initialized_new else _get_existing_primary_base_url(cfg_data)
    candidate_base_url = (
        cleaned_url
        if cleaned_url is not None
        else (PROVIDER_PRESETS[preset]["base_url"] if preset is not None else old_base_norm)
    )
    new_base_norm = _normalize_url_for_compare(candidate_base_url)
    endpoint_changed = bool(old_base_norm and new_base_norm and old_base_norm != new_base_norm)

    touched_fields: dict[str, Any] = {}
    if preset is not None:
        pinfo = PROVIDER_PRESETS[preset]
        touched_fields["name"] = pinfo["name"]
        touched_fields["base_url"] = pinfo["base_url"]
        touched_fields["model"] = pinfo["model"]
        touched_fields["extra_body"] = json.loads(json.dumps(pinfo["extra_body"]))
        if "timeout_seconds" in pinfo:
            touched_fields["timeout_seconds"] = float(pinfo["timeout_seconds"])
    if cleaned_url is not None:
        touched_fields["base_url"] = cleaned_url
    if cleaned_model is not None:
        touched_fields["model"] = cleaned_model
    if any(x is not None for x in (preset, cleaned_url, cleaned_model)):
        touched_fields["enabled"] = True

    if api_key is not None:
        touched_fields["api_key"] = api_key
    elif preset == "local":
        touched_fields["api_key"] = ""
    elif endpoint_changed:
        touched_fields["api_key"] = ""
        if not dry_run:
            raise ValueError(
                "Changing provider base_url requires supplying a new API key (--api-key-env, --api-key-file, or --prompt-key)."
            )

    for k, v in touched_fields.items():
        new_cfg[k] = json.loads(json.dumps(v)) if isinstance(v, (dict, list)) else v

    if (
        isinstance(new_cfg.get("providers"), list)
        and len(new_cfg["providers"]) > 0
        and isinstance(new_cfg["providers"][0], dict)
    ):
        for k, v in touched_fields.items():
            new_cfg["providers"][0][k] = (
                json.loads(json.dumps(v)) if isinstance(v, (dict, list)) else v
            )

    summary = {
        "updated": bool(touched_fields or initialized_new),
        "initialized_new": initialized_new,
        "preset": preset,
        "name": str(new_cfg.get("name", "primary") or "primary"),
        "base_url": _sanitize_url_for_summary(str(new_cfg.get("base_url", "") or "")),
        "model": str(new_cfg.get("model", "") or ""),
        "has_api_key": bool(str(new_cfg.get("api_key", "") or "").strip()),
    }
    return new_cfg, summary


def _sanitize_verify_error(exc: Exception, api_key: str) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        raw_msg = f"HTTP {exc.code}: {exc.reason}"
    elif isinstance(exc, urllib.error.URLError):
        raw_msg = f"URL error: {exc.reason}"
    else:
        raw_msg = str(exc) or exc.__class__.__name__
    if api_key and api_key in raw_msg:
        raw_msg = raw_msg.replace(api_key, "***")
    raw_msg = _URL_IN_RULE_RE.sub(lambda m: _sanitize_url_for_summary(m.group(0)), raw_msg)
    return mask_secrets(raw_msg)[:240]


def verify_providers(
    cfg_data: dict[str, Any],
    *,
    hook_src_path: Path | None = None,
    timeout_seconds: float | None = None,
) -> dict[str, Any]:
    """Run a minimal privacy-free online probe against each enabled provider using hook.py's 3-state parser."""
    hook_mod = _load_hook_module(hook_src_path)
    providers = hook_mod.normalize_providers(cfg_data)
    if not providers:
        return {
            "ok": False,
            "providers": [],
            "error": "No enabled providers configured (set base_url/model or use --preset).",
        }

    probe_topo = hook_mod.resolve_topology({}, home="/home/user")
    probe_conv_ctx = {
        "recent_user_turns": ["#T0_CURRENT: check repository git status"],
        "pre_user_proposal_anchor": [],
        "subagent_task_brief": "",
        "recent_tool_calls": [],
    }

    results: list[dict[str, Any]] = []
    for prov in providers:
        name = str(prov.get("name", "primary") or "primary")
        model = str(prov.get("model", "") or "")
        raw_url = str(prov.get("base_url", "") or "")
        safe_url = _sanitize_url_for_summary(raw_url)
        api_key = str(prov.get("api_key", "") or "")
        eff_timeout = (
            float(timeout_seconds)
            if timeout_seconds is not None
            else max(float(prov.get("timeout_seconds", 3.2)), 8.0)
        )
        t0 = time.monotonic()
        try:
            verdict, _reason, _rule = hook_mod._call_layer3_llm(
                provider_cfg=prov,
                cmd="git status",
                cwd="/home/user/project",
                workspace_paths=["/home/user/project"],
                is_subagent=False,
                conv_ctx=probe_conv_ctx,
                high_impact_scopes=set(),
                human_approved_grants=[],
                effective_timeout=eff_timeout,
                topology=probe_topo,
                tool_name="run_command",
                mask_outbound=True,
                custom_rules=None,
            )
            latency_ms = int(round((time.monotonic() - t0) * 1000.0))
            if verdict not in ("allow", "soft_deny", "hard_deny"):
                raise ValueError(f"Unexpected verdict: {verdict!r}")
            results.append(
                {
                    "name": name,
                    "model": model,
                    "base_url": safe_url,
                    "ok": True,
                    "latency_ms": latency_ms,
                    "verdict": verdict,
                    "error": None,
                }
            )
        except Exception as exc:
            latency_ms = int(round((time.monotonic() - t0) * 1000.0))
            results.append(
                {
                    "name": name,
                    "model": model,
                    "base_url": safe_url,
                    "ok": False,
                    "latency_ms": latency_ms,
                    "verdict": None,
                    "error": _sanitize_verify_error(exc, api_key),
                }
            )

    all_ok = len(results) > 0 and all(item["ok"] for item in results)
    return {
        "ok": all_ok,
        "providers": results,
    }


def verify_installed_config(
    *,
    home: Path,
    config_dir: Path | None = None,
    local_dir: Path | None = None,
    hook_src_path: Path | None = None,
    honor_env: bool | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Standalone --verify against the currently configured config.json (or legacy fallback)."""
    paths = default_paths_for_home(home, config_dir, local_dir=local_dir, honor_env=honor_env)
    effective_src = hook_src_path if hook_src_path is not None else paths["hook_src_path"]
    cfg_path = paths["classifier_config_path"]
    legacy_cfg_path = paths["legacy_classifier_config_path"]

    use_env = _should_honor_env(paths["home"], honor_env)
    reg_env = _extract_registered_hook_env(paths["hooks_json_path"])
    has_env_cfg = bool(
        os.environ.get("AGY_AUTOPILOT_CONFIG", "").strip()
        or os.environ.get("AGY_CLASSIFIER_CONFIG", "").strip()
    )
    if (
        config_dir is None
        and local_dir is None
        and not (use_env and has_env_cfg)
        and "AGY_AUTOPILOT_CONFIG" in reg_env
    ):
        cfg_path = Path(os.path.realpath(os.path.expanduser(reg_env["AGY_AUTOPILOT_CONFIG"])))

    default_new_cfg = paths["home"] / ".config" / "agy-autopilot" / "config.json"
    effective_cfg_path = cfg_path
    if (
        cfg_path == default_new_cfg
        and not cfg_path.exists()
        and not cfg_path.is_symlink()
        and legacy_cfg_path.is_file()
    ):
        effective_cfg_path = legacy_cfg_path

    if dry_run:
        return {
            "ok": True,
            "skipped": True,
            "reason": "dry_run",
            "config_path": str(effective_cfg_path),
            "providers": [],
        }

    if not effective_cfg_path.is_file():
        return {
            "ok": False,
            "config_path": str(effective_cfg_path),
            "providers": [],
            "error": f"Classifier config not found: {effective_cfg_path}",
        }
    try:
        cfg_obj = json.loads(effective_cfg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "ok": False,
            "config_path": str(effective_cfg_path),
            "providers": [],
            "error": f"Failed to parse {effective_cfg_path}: {exc}",
        }
    if not isinstance(cfg_obj, dict):
        return {
            "ok": False,
            "config_path": str(effective_cfg_path),
            "providers": [],
            "error": f"Classifier config root must be a JSON object: {effective_cfg_path}",
        }

    res = verify_providers(cfg_obj, hook_src_path=effective_src)
    res["config_path"] = str(effective_cfg_path)
    return res


def atomic_write_bytes(target: Path, content: bytes, mode: int) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    tmp_p = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_p, mode)
        os.replace(tmp_p, target)
    except Exception:
        tmp_p.unlink(missing_ok=True)
        raise


def atomic_write_json(target: Path, obj: dict[str, Any], mode: int) -> None:
    rendered = (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    json.loads(rendered.decode("utf-8"))
    atomic_write_bytes(target, rendered, mode)


def _create_exclusive_backup_dir(backup_root: Path, suffix: str = "agy-autopilot") -> Path:
    backup_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    ts = dt.datetime.now().strftime(f"%Y%m%d-%H%M%S-{suffix}")
    bak_dir = backup_root / ts
    try:
        bak_dir.mkdir(parents=False, mode=0o700, exist_ok=False)
    except FileExistsError:
        ts_us = dt.datetime.now().strftime(f"%Y%m%d-%H%M%S-%f-{suffix}")
        bak_dir = backup_root / ts_us
        bak_dir.mkdir(parents=False, mode=0o700, exist_ok=False)
    os.chmod(bak_dir, 0o700)
    return bak_dir


def _restore_from_manifest_unlocked(
    *,
    backup_dir: Path,
    target_map: dict[str, Path],
    only_keys: list[str] | None = None,
    allow_target_mismatch: bool = False,
    dry_run: bool = False,
) -> list[str]:
    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Backup manifest missing: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    targets_meta = manifest.get("targets")
    if not isinstance(targets_meta, dict):
        raise ValueError("Invalid manifest.json: missing 'targets' object")

    if only_keys is None:
        for req_key in MANDATORY_MANIFEST_KEYS:
            if req_key not in targets_meta:
                raise ValueError(f"Invalid manifest.json: missing mandatory target {req_key!r}")
        keys_to_restore = [k for k in MANDATORY_MANIFEST_KEYS if k in target_map]
        for opt_key in ("classifier_config", "legacy_hook_bin"):
            if opt_key in targets_meta and opt_key in target_map:
                keys_to_restore.append(opt_key)
    else:
        keys_to_restore = [k for k in only_keys if k in target_map]

    # Verify mandatory target-bound paths before mutating any destination file
    if only_keys is None and not allow_target_mismatch:
        manifest_target_paths = manifest.get("target_paths")
        if not isinstance(manifest_target_paths, dict):
            raise ValueError("Invalid manifest.json: missing 'target_paths' object")
        for key in keys_to_restore:
            recorded_path = manifest_target_paths.get(key)
            if not isinstance(recorded_path, str) or not recorded_path.strip():
                raise ValueError(f"Invalid manifest.json: missing target_paths entry for {key!r}")
            actual_path = os.path.abspath(str(target_map[key]))
            if actual_path != os.path.abspath(recorded_path):
                raise ValueError(
                    f"Manifest target path mismatch for {key}: "
                    f"backup recorded {recorded_path!r}, refusing to overwrite {actual_path!r}"
                )

    # Pre-validate ALL backup files, boolean `existed`, SHA-256 digests, and JSON syntax BEFORE mutating any target
    staged_bytes: dict[str, tuple[bool, bytes | None, int | None]] = {}
    for key in keys_to_restore:
        meta = targets_meta.get(key)
        if not isinstance(meta, dict):
            raise ValueError(f"Manifest missing entry for {key}")
        existed_val = meta.get("existed")
        if not isinstance(existed_val, bool):
            raise ValueError(f"Manifest entry for {key} missing boolean 'existed'")
        if not existed_val:
            staged_bytes[key] = (False, None, None)
            continue
        bname = meta.get("backup_file")
        expected_sha = meta.get("sha256")
        recorded_mode = meta.get("mode")
        if (
            not isinstance(bname, str)
            or not isinstance(expected_sha, str)
            or not isinstance(recorded_mode, int)
            or isinstance(recorded_mode, bool)
        ):
            raise ValueError(f"Corrupt manifest metadata for {key}")
        bpath = backup_dir / bname
        if not bpath.is_file():
            raise FileNotFoundError(f"Backup file missing for {key}: {bpath}")
        raw = bpath.read_bytes()
        if _sha256_bytes(raw) != expected_sha:
            raise ValueError(f"SHA-256 mismatch for backup file {bname}")
        if bname.endswith(".json"):
            json.loads(raw.decode("utf-8"))
        staged_bytes[key] = (True, raw, recorded_mode)

    if dry_run:
        planned: list[str] = []
        for key in keys_to_restore:
            dst = target_map[key]
            existed, _, _ = staged_bytes[key]
            planned.append(str(dst) if existed else f"remove:{dst}")
        return planned

    # Snapshot every destination's current pre-rollback state in memory for compensating rollback on OSError
    pre_rollback_snapshot: dict[str, tuple[bool, bytes | None, int | None]] = {}
    for key in keys_to_restore:
        dst = target_map[key]
        if dst.is_file():
            pre_rollback_snapshot[key] = (
                True,
                dst.read_bytes(),
                stat.S_IMODE(dst.stat().st_mode),
            )
        else:
            pre_rollback_snapshot[key] = (False, None, None)

    restored: list[str] = []
    mutated_keys: list[str] = []
    try:
        for key in keys_to_restore:
            dst = target_map[key]
            existed, raw, recorded_mode = staged_bytes[key]
            if not existed:
                if dst.exists():
                    dst.unlink()
                    mutated_keys.append(key)
                restored.append(f"removed:{dst}")
            else:
                assert raw is not None and recorded_mode is not None
                effective_mode = 0o600 if key == "classifier_config" else recorded_mode
                atomic_write_bytes(dst, raw, effective_mode)
                mutated_keys.append(key)
                restored.append(str(dst))
    except Exception as orig_exc:
        comp_errors: list[str] = []
        for prev_key in reversed(mutated_keys):
            dst = target_map[prev_key]
            prev_existed, prev_raw, prev_mode = pre_rollback_snapshot[prev_key]
            try:
                if not prev_existed:
                    dst.unlink(missing_ok=True)
                else:
                    assert prev_raw is not None and prev_mode is not None
                    effective_prev_mode = (
                        0o600 if prev_key == "classifier_config" else prev_mode
                    )
                    atomic_write_bytes(dst, prev_raw, effective_prev_mode)
            except Exception as comp_exc:
                comp_errors.append(f"{prev_key}: {comp_exc}")
        if comp_errors:
            raise RuntimeError(
                f"Rollback failed ({orig_exc}); compensating restore errors: {'; '.join(comp_errors)}"
            ) from orig_exc
        raise
    return restored


def _infer_home_and_config_dir(
    home: Path | None,
    config_dir: Path | None,
    local_dir: Path | None,
    settings_path: Path,
    classifier_config_path: Path | None,
) -> tuple[Path, Path]:
    if home is not None:
        resolved_home = home.expanduser().resolve()
    else:
        parts = settings_path.parts
        if (
            len(parts) >= 4
            and parts[-1] == "settings.json"
            and parts[-2] == "antigravity-cli"
            and parts[-3] == ".gemini"
        ):
            resolved_home = settings_path.parent.parent.parent
        else:
            resolved_home = Path.home()

    if config_dir is not None:
        resolved_cfg = config_dir.expanduser().resolve()
    elif local_dir is not None:
        resolved_cfg = local_dir.expanduser().resolve()
    elif classifier_config_path is not None:
        resolved_cfg = classifier_config_path.parent
    else:
        resolved_cfg = resolved_home / ".config" / "agy-autopilot"
    return resolved_home, resolved_cfg


def apply_install(
    *,
    settings_path: Path,
    hooks_json_path: Path,
    hook_bin_path: Path,
    hook_src_path: Path | None = None,
    backup_root: Path,
    classifier_config_path: Path | None = None,
    openrouter_fallback_path: Path | None = None,
    explicit_fallback: bool = False,
    clear_fallbacks: bool = False,
    topology_file_path: Path | None = None,
    custom_rules_file_path: Path | None = None,
    preset: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    fallback_api_key: str | None = None,
    verify: bool = False,
    home: Path | None = None,
    config_dir: Path | None = None,
    local_dir: Path | None = None,
    state_path: Path | None = None,
    audit_log_path: Path | None = None,
    legacy_hook_bin_path: Path | None = None,
    legacy_classifier_config_path: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    effective_src = hook_src_path if hook_src_path is not None else default_hook_src_path()
    if not effective_src.is_file():
        raise FileNotFoundError(f"Hook source missing: {effective_src}")
    if clear_fallbacks and (explicit_fallback or fallback_api_key is not None):
        raise ValueError(
            "--clear-fallbacks cannot be combined with --fallback-file or --fallback-api-key-env."
        )
    if preset is not None and preset not in PROVIDER_PRESETS:
        raise ValueError(
            f"Unknown preset {preset!r} (choose from: {', '.join(PROVIDER_PRESETS.keys())})"
        )
    if base_url is not None:
        _validate_base_url(base_url)
    if model is not None and not str(model).strip():
        raise ValueError("--model must be a non-empty string.")

    resolved_home, resolved_cfg_dir = _infer_home_and_config_dir(
        home, config_dir, local_dir, settings_path, classifier_config_path
    )
    resolved_state = (
        state_path.expanduser().resolve()
        if state_path is not None
        else (resolved_home / ".local" / "state" / "agy-autopilot" / "state.json")
    )
    resolved_audit = (
        audit_log_path.expanduser().resolve()
        if audit_log_path is not None
        else (resolved_state.parent / "decisions.jsonl")
    )

    eff_legacy_hook_bin = (
        legacy_hook_bin_path
        if legacy_hook_bin_path is not None
        else (hook_bin_path.parent / "classifier_hook.py")
    )
    if os.path.abspath(str(eff_legacy_hook_bin)) == os.path.abspath(str(hook_bin_path)):
        eff_legacy_hook_bin = None  # type: ignore[assignment]

    eff_legacy_cfg = (
        legacy_classifier_config_path
        if legacy_classifier_config_path is not None
        else (resolved_home / ".config" / "agent-kit" / "local" / "agy-classifier.json")
    )

    wants_primary_update = any(x is not None for x in (preset, base_url, model, api_key))
    can_bootstrap_new_cfg = (preset is not None) or (
        base_url is not None and model is not None
    )

    def _validate_and_load_classifier_cfg() -> tuple[
        dict[str, Any] | None, bool, bool, bool, bool, bool, bool
    ]:
        merge_topo = topology_file_path is not None
        merge_custom_rules = custom_rules_file_path is not None
        imported_legacy = False
        initialized_new = False
        loaded_base: dict[str, Any] | None = None

        if classifier_config_path is not None and classifier_config_path.is_file():
            raw_text = classifier_config_path.read_text(encoding="utf-8")
            try:
                loaded_obj = json.loads(raw_text)
            except Exception as exc:
                raise ValueError(
                    f"Classifier config must be a valid JSON object: {classifier_config_path}"
                ) from exc
            if not isinstance(loaded_obj, dict):
                raise ValueError(
                    f"Classifier config must be a valid JSON object: {classifier_config_path}"
                )
            loaded_base = loaded_obj
        elif (
            classifier_config_path is not None
            and eff_legacy_cfg is not None
            and os.path.abspath(str(eff_legacy_cfg)) != os.path.abspath(str(classifier_config_path))
            and eff_legacy_cfg.is_file()
        ):
            try:
                legacy_obj = json.loads(eff_legacy_cfg.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ValueError(
                    f"Legacy classifier config must be a valid JSON object: {eff_legacy_cfg}"
                ) from exc
            if not isinstance(legacy_obj, dict):
                raise ValueError(
                    f"Legacy classifier config must be a valid JSON object: {eff_legacy_cfg}"
                )
            loaded_base = legacy_obj
            imported_legacy = True
        elif classifier_config_path is not None and can_bootstrap_new_cfg:
            loaded_base = _bootstrap_default_config(
                hook_src_path=effective_src,
                keep_default_extra_body=(preset is not None),
            )
            initialized_new = True
        elif wants_primary_update:
            raise ValueError(
                "Initializing a new config.json requires --preset or both --base-url and --model."
            )

        if clear_fallbacks:
            merge_fb = False
        elif explicit_fallback:
            merge_fb = True
        else:
            ignore_default_fb = (
                isinstance(loaded_base, dict)
                and loaded_base.get("ignore_default_fallback_file") is True
            )
            merge_fb = bool(
                not ignore_default_fb
                and loaded_base is not None
                and classifier_config_path is not None
                and openrouter_fallback_path is not None
                and openrouter_fallback_path.is_file()
            )
        if fallback_api_key is not None and not merge_fb:
            raise ValueError("--fallback-api-key-env requires --fallback-file.")

        update_cfg = (
            initialized_new
            or imported_legacy
            or wants_primary_update
            or merge_fb
            or merge_topo
            or merge_custom_rules
            or clear_fallbacks
        )

        if merge_fb and openrouter_fallback_path is None:
            raise FileNotFoundError(
                f"Fallback provider file missing: {openrouter_fallback_path}"
            )
        if (
            merge_fb
            or merge_topo
            or merge_custom_rules
            or wants_primary_update
            or clear_fallbacks
        ) and classifier_config_path is None:
            raise FileNotFoundError(
                f"Classifier config missing: {classifier_config_path}"
            )
        if (merge_fb or merge_topo or merge_custom_rules or clear_fallbacks) and loaded_base is None:
            raise FileNotFoundError(
                f"Classifier config missing: {classifier_config_path}"
            )

        return (
            loaded_base,
            merge_fb,
            merge_topo,
            merge_custom_rules,
            update_cfg,
            imported_legacy,
            initialized_new,
        )

    def _prepare_candidate_config(
        cfg_data: dict[str, Any] | None,
        *,
        should_merge_fallback: bool,
        should_merge_topology: bool,
        should_merge_custom_rules: bool,
        initialized_new_cfg: bool,
        imported_legacy_cfg: bool,
    ) -> tuple[
        dict[str, Any] | None,
        dict[str, Any] | None,
        dict[str, Any],
        dict[str, Any],
        dict[str, Any],
        dict[str, Any],
    ]:
        working_cfg = cfg_data
        new_cfg: dict[str, Any] | None = (
            json.loads(json.dumps(cfg_data))
            if ((imported_legacy_cfg or initialized_new_cfg) and cfg_data is not None)
            else None
        )
        primary_summary: dict[str, Any] = {
            "updated": False,
            "initialized_new": initialized_new_cfg,
        }
        if (wants_primary_update or initialized_new_cfg) and working_cfg is not None:
            working_cfg, primary_summary = _apply_primary_provider_options(
                working_cfg,
                preset=preset,
                base_url=base_url,
                model=model,
                api_key=api_key,
                initialized_new=initialized_new_cfg,
                dry_run=dry_run,
            )
            new_cfg = working_cfg

        fallback_summary: dict[str, Any] = {"merged": False}
        if clear_fallbacks:
            if working_cfg is None:
                raise ValueError(
                    f"Classifier config must be a JSON object: {classifier_config_path}"
                )
            working_cfg = json.loads(json.dumps(working_cfg))
            prev_fb_count = (
                len(working_cfg.get("fallback_providers", []))
                if isinstance(working_cfg.get("fallback_providers"), list)
                else 0
            )
            working_cfg["fallback_providers"] = []
            if (
                isinstance(working_cfg.get("providers"), list)
                and len(working_cfg["providers"]) > 1
            ):
                working_cfg["providers"] = [working_cfg["providers"][0]]
            working_cfg["ignore_default_fallback_file"] = True
            fallback_summary = {
                "merged": False,
                "cleared": True,
                "removed_fallback_count": prev_fb_count,
            }
            new_cfg = working_cfg
        elif should_merge_fallback and openrouter_fallback_path is not None:
            if working_cfg is None:
                raise ValueError(
                    f"Classifier config must be a JSON object: {classifier_config_path}"
                )
            fb_data = json.loads(openrouter_fallback_path.read_text(encoding="utf-8"))
            if isinstance(fb_data, dict) and fallback_api_key is not None:
                fb_data = dict(fb_data)
                fb_data["api_key"] = fallback_api_key
            working_cfg, fallback_summary = build_updated_classifier_config(working_cfg, fb_data)
            if explicit_fallback:
                working_cfg.pop("ignore_default_fallback_file", None)
            new_cfg = working_cfg

        topology_summary: dict[str, Any] = {"merged": False}
        if should_merge_topology and topology_file_path is not None:
            if working_cfg is None:
                raise ValueError(
                    f"Classifier config must be a JSON object: {classifier_config_path}"
                )
            topo_data = json.loads(topology_file_path.read_text(encoding="utf-8"))
            working_cfg, topology_summary = merge_topology_into_classifier_config(
                working_cfg, topo_data
            )
            new_cfg = working_cfg

        custom_rules_summary: dict[str, Any] = {"merged": False}
        if should_merge_custom_rules and custom_rules_file_path is not None:
            if working_cfg is None:
                raise ValueError(
                    f"Classifier config must be a JSON object: {classifier_config_path}"
                )
            rules_data = json.loads(custom_rules_file_path.read_text(encoding="utf-8"))
            working_cfg, custom_rules_summary = merge_custom_rules_into_classifier_config(
                working_cfg, rules_data
            )
            new_cfg = working_cfg

        return (
            working_cfg,
            new_cfg,
            primary_summary,
            fallback_summary,
            topology_summary,
            custom_rules_summary,
        )

    if dry_run:
        settings_data = (
            json.loads(settings_path.read_text(encoding="utf-8"))
            if settings_path.is_file()
            else {}
        )
        hooks_data = (
            json.loads(hooks_json_path.read_text(encoding="utf-8"))
            if hooks_json_path.is_file()
            else {}
        )
        (
            cfg_data,
            should_merge_fallback,
            should_merge_topology,
            should_merge_custom_rules,
            _,
            imported_legacy_cfg,
            initialized_new_cfg,
        ) = _validate_and_load_classifier_cfg()
        (
            working_cfg,
            _,
            primary_summary,
            fallback_summary,
            topology_summary,
            custom_rules_summary,
        ) = _prepare_candidate_config(
            cfg_data,
            should_merge_fallback=should_merge_fallback,
            should_merge_topology=should_merge_topology,
            should_merge_custom_rules=should_merge_custom_rules,
            initialized_new_cfg=initialized_new_cfg,
            imported_legacy_cfg=imported_legacy_cfg,
        )
        extra_allow = _extract_extra_allow_rules(working_cfg)
        _, settings_summary = build_updated_settings(
            settings_data,
            home=resolved_home,
            config_dir=resolved_cfg_dir,
            extra_allow_rules=extra_allow,
        )
        had_legacy_entry = isinstance(hooks_data, dict) and LEGACY_HOOK_KEY in hooks_data
        has_legacy_bin = bool(eff_legacy_hook_bin is not None and eff_legacy_hook_bin.is_file())
        new_hooks = build_updated_hooks(
            hooks_data,
            hook_bin_path,
            home=resolved_home,
            config_dir=resolved_cfg_dir,
            classifier_config_path=classifier_config_path,
            state_path=resolved_state,
            audit_log_path=resolved_audit,
        )
        out_dry: dict[str, Any] = {
            "mode": "dry_run",
            "settings_path": str(settings_path),
            "hooks_json_path": str(hooks_json_path),
            "hook_bin_path": str(hook_bin_path),
            "hook_src_path": str(effective_src),
            "settings_summary": settings_summary,
            "primary_summary": primary_summary,
            "fallback_summary": fallback_summary,
            "topology_summary": topology_summary,
            "custom_rules_summary": custom_rules_summary,
            "migration": {
                "imported_legacy_config": imported_legacy_cfg,
                "removed_legacy_hook_entry": had_legacy_entry,
                "removed_legacy_hook_bin": has_legacy_bin,
            },
            "active_hooks": list(new_hooks.keys()),
            "registered_events": ["PreToolUse", "PostToolUse"],
        }
        if verify:
            out_dry["verify"] = {
                "ok": None,
                "skipped": True,
                "reason": "dry_run",
                "providers": [],
            }
        return out_dry

    pre_verify_cfg: dict[str, Any] | None = None
    verify_res: dict[str, Any] | None = None
    if verify:
        (
            pre_cfg_data,
            pre_merge_fb,
            pre_merge_topo,
            pre_merge_cr,
            _,
            pre_imported_legacy,
            pre_init_new,
        ) = _validate_and_load_classifier_cfg()
        (
            pre_verify_cfg,
            _,
            _,
            _,
            _,
            _,
        ) = _prepare_candidate_config(
            pre_cfg_data,
            should_merge_fallback=pre_merge_fb,
            should_merge_topology=pre_merge_topo,
            should_merge_custom_rules=pre_merge_cr,
            initialized_new_cfg=pre_init_new,
            imported_legacy_cfg=pre_imported_legacy,
        )
        if pre_verify_cfg is None:
            verify_res = {
                "ok": False,
                "providers": [],
                "error": f"Classifier config not found for --verify: {classifier_config_path}",
            }
            raise ProviderVerificationError(verify_res)
        verify_res = verify_providers(pre_verify_cfg, hook_src_path=effective_src)
        if not verify_res.get("ok"):
            raise ProviderVerificationError(verify_res)

    with InstallerLock(backup_root, settings_path):
        settings_data = (
            json.loads(settings_path.read_text(encoding="utf-8"))
            if settings_path.is_file()
            else {}
        )
        hooks_data = (
            json.loads(hooks_json_path.read_text(encoding="utf-8"))
            if hooks_json_path.is_file()
            else {}
        )
        (
            cfg_data,
            should_merge_fallback,
            should_merge_topology,
            should_merge_custom_rules,
            should_update_classifier_cfg,
            imported_legacy_cfg,
            initialized_new_cfg,
        ) = _validate_and_load_classifier_cfg()
        (
            working_cfg,
            new_cfg,
            primary_summary,
            fallback_summary,
            topology_summary,
            custom_rules_summary,
        ) = _prepare_candidate_config(
            cfg_data,
            should_merge_fallback=should_merge_fallback,
            should_merge_topology=should_merge_topology,
            should_merge_custom_rules=should_merge_custom_rules,
            initialized_new_cfg=initialized_new_cfg,
            imported_legacy_cfg=imported_legacy_cfg,
        )

        if verify and working_cfg != pre_verify_cfg:
            if working_cfg is None:
                verify_res = {
                    "ok": False,
                    "providers": [],
                    "error": f"Classifier config not found for --verify: {classifier_config_path}",
                }
                raise ProviderVerificationError(verify_res)
            verify_res = verify_providers(working_cfg, hook_src_path=effective_src)
            if not verify_res.get("ok"):
                raise ProviderVerificationError(verify_res)

        extra_allow = _extract_extra_allow_rules(working_cfg)
        new_settings, settings_summary = build_updated_settings(
            settings_data,
            home=resolved_home,
            config_dir=resolved_cfg_dir,
            extra_allow_rules=extra_allow,
        )
        had_legacy_entry = isinstance(hooks_data, dict) and LEGACY_HOOK_KEY in hooks_data
        has_legacy_bin = bool(eff_legacy_hook_bin is not None and eff_legacy_hook_bin.is_file())
        new_hooks = build_updated_hooks(
            hooks_data,
            hook_bin_path,
            home=resolved_home,
            config_dir=resolved_cfg_dir,
            classifier_config_path=classifier_config_path,
            state_path=resolved_state,
            audit_log_path=resolved_audit,
        )
        hook_bytes = effective_src.read_bytes()

        # 1. Create exclusive 0700 backup dir and write 0600 copies + manifest.json
        bak_dir = _create_exclusive_backup_dir(backup_root)

        target_map: dict[str, Path] = {
            "hook_bin": hook_bin_path,
            "hooks_json": hooks_json_path,
            "settings_json": settings_path,
        }
        backup_names: dict[str, str] = {
            "hook_bin": "agy_autopilot_hook.py.prev",
            "hooks_json": "hooks.json",
            "settings_json": "settings.json",
        }
        if should_update_classifier_cfg and classifier_config_path is not None:
            target_map["classifier_config"] = classifier_config_path
            backup_names["classifier_config"] = "config.json"
        if has_legacy_bin and eff_legacy_hook_bin is not None:
            target_map["legacy_hook_bin"] = eff_legacy_hook_bin
            backup_names["legacy_hook_bin"] = "classifier_hook.py.legacy"

        targets_meta: dict[str, Any] = {}
        for key, src_path in target_map.items():
            if src_path.is_file():
                bname = backup_names[key]
                dst = bak_dir / bname
                shutil.copy2(src_path, dst)
                os.chmod(dst, 0o600)
                raw = dst.read_bytes()
                targets_meta[key] = {
                    "existed": True,
                    "mode": stat.S_IMODE(src_path.stat().st_mode),
                    "sha256": _sha256_bytes(raw),
                    "backup_file": bname,
                }
            else:
                targets_meta[key] = {
                    "existed": False,
                    "mode": None,
                    "sha256": None,
                    "backup_file": None,
                }

        manifest = {
            "version": 1,
            "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "target_paths": {k: os.path.abspath(str(p)) for k, p in target_map.items()},
            "targets": targets_meta,
        }
        atomic_write_json(bak_dir / "manifest.json", manifest, 0o600)

        # 2. Safe write order: config.json -> agy_autopilot_hook.py -> hooks.json -> remove legacy hook bin -> settings.json LAST
        #    Auto-rollback already-written targets if any later step raises!
        written_keys: list[str] = []
        try:
            if new_cfg is not None and classifier_config_path is not None:
                classifier_config_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                atomic_write_json(classifier_config_path, new_cfg, 0o600)
                written_keys.append("classifier_config")

            atomic_write_bytes(hook_bin_path, hook_bytes, 0o700)
            written_keys.append("hook_bin")

            hooks_mode = (
                stat.S_IMODE(hooks_json_path.stat().st_mode)
                if hooks_json_path.is_file()
                else 0o600
            )
            atomic_write_json(hooks_json_path, new_hooks, hooks_mode)
            written_keys.append("hooks_json")

            if has_legacy_bin and eff_legacy_hook_bin is not None:
                eff_legacy_hook_bin.unlink(missing_ok=True)
                written_keys.append("legacy_hook_bin")

            settings_mode = (
                stat.S_IMODE(settings_path.stat().st_mode)
                if settings_path.is_file()
                else 0o600
            )
            settings_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            atomic_write_json(settings_path, new_settings, settings_mode)
            written_keys.append("settings_json")
        except Exception:
            if written_keys:
                _restore_from_manifest_unlocked(
                    backup_dir=bak_dir,
                    target_map=target_map,
                    only_keys=list(reversed(written_keys)),
                )
            raise

        out_apply: dict[str, Any] = {
            "mode": "apply",
            "backup_dir": str(bak_dir),
            "backed_up_prev_hook": targets_meta["hook_bin"]["existed"],
            "hook_bin": str(hook_bin_path),
            "hook_bin_mode": oct(stat.S_IMODE(hook_bin_path.stat().st_mode)),
            "active_hooks": list(new_hooks.keys()),
            "registered_events": ["PreToolUse", "PostToolUse"],
            "settings_summary": settings_summary,
            "primary_summary": primary_summary,
            "fallback_summary": fallback_summary,
            "topology_summary": topology_summary,
            "custom_rules_summary": custom_rules_summary,
            "migration": {
                "imported_legacy_config": imported_legacy_cfg,
                "removed_legacy_hook_entry": had_legacy_entry,
                "removed_legacy_hook_bin": has_legacy_bin,
            },
        }
        if verify_res is not None:
            out_apply["verify"] = verify_res
        return out_apply


def rollback_install(
    *,
    backup_dir: Path,
    settings_path: Path,
    hooks_json_path: Path,
    hook_bin_path: Path,
    classifier_config_path: Path | None = None,
    legacy_hook_bin_path: Path | None = None,
    backup_root: Path | None = None,
    allow_target_mismatch: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    if not backup_dir.is_dir():
        raise FileNotFoundError(f"Backup directory not found: {backup_dir}")

    lock_root = backup_root if backup_root is not None else backup_dir.parent
    target_map: dict[str, Path] = {
        "settings_json": settings_path,
        "hooks_json": hooks_json_path,
        "hook_bin": hook_bin_path,
    }
    if classifier_config_path is not None:
        target_map["classifier_config"] = classifier_config_path

    eff_legacy = (
        legacy_hook_bin_path
        if legacy_hook_bin_path is not None
        else (hook_bin_path.parent / "classifier_hook.py")
    )
    if os.path.abspath(str(eff_legacy)) != os.path.abspath(str(hook_bin_path)):
        target_map["legacy_hook_bin"] = eff_legacy

    if dry_run:
        planned = _restore_from_manifest_unlocked(
            backup_dir=backup_dir,
            target_map=target_map,
            allow_target_mismatch=allow_target_mismatch,
            dry_run=True,
        )
        return {
            "mode": "dry_run",
            "restored_from": str(backup_dir),
            "would_restore_files": planned,
        }

    with InstallerLock(lock_root, settings_path):
        restored = _restore_from_manifest_unlocked(
            backup_dir=backup_dir,
            target_map=target_map,
            allow_target_mismatch=allow_target_mismatch,
            dry_run=False,
        )

    return {
        "mode": "rollback",
        "restored_from": str(backup_dir),
        "restored_files": restored,
    }


def _find_pre_install_settings_snapshot(
    *,
    backup_root: Path,
    settings_path: Path,
    hooks_json_path: Path,
    hook_bin_path: Path,
) -> tuple[dict[str, Any] | None, Path | None]:
    """Find the most recent valid pre-install backup (hook_bin.existed == False) and return its settings.json snapshot."""
    if not backup_root.is_dir():
        return None, None
    expected_paths = {
        "settings_json": os.path.abspath(str(settings_path)),
        "hooks_json": os.path.abspath(str(hooks_json_path)),
        "hook_bin": os.path.abspath(str(hook_bin_path)),
    }
    candidates = sorted(
        (d for d in backup_root.iterdir() if d.is_dir()),
        key=lambda p: p.name,
        reverse=True,
    )
    for bak_dir in candidates:
        manifest_path = bak_dir / "manifest.json"
        if not manifest_path.is_file():
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        tpaths = manifest.get("target_paths")
        targets = manifest.get("targets")
        if not isinstance(tpaths, dict) or not isinstance(targets, dict):
            continue
        if any(
            not isinstance(tpaths.get(k), str)
            or os.path.abspath(str(tpaths[k])) != v
            for k, v in expected_paths.items()
        ):
            continue
        hb_meta = targets.get("hook_bin")
        s_meta = targets.get("settings_json")
        if not (isinstance(hb_meta, dict) and hb_meta.get("existed") is False):
            continue
        if not (isinstance(s_meta, dict) and s_meta.get("existed") is True):
            continue
        bname = s_meta.get("backup_file")
        expected_sha = s_meta.get("sha256")
        if not isinstance(bname, str) or not isinstance(expected_sha, str):
            continue
        bpath = bak_dir / bname
        if not bpath.is_file():
            continue
        try:
            raw = bpath.read_bytes()
            if _sha256_bytes(raw) != expected_sha:
                continue
            bak_settings = json.loads(raw.decode("utf-8"))
        except Exception:
            continue
        if isinstance(bak_settings, dict):
            return bak_settings, bak_dir
    return None, None


def _compute_surgical_uninstall_plan(
    *,
    settings_path: Path,
    hooks_json_path: Path,
    hook_bin_path: Path,
    backup_root: Path,
    resolved_home: Path,
    resolved_cfg_dir: Path,
) -> dict[str, Any]:
    hooks_changed = False
    new_hooks: dict[str, Any] | None = None
    if hooks_json_path.is_file():
        hooks_obj = json.loads(hooks_json_path.read_text(encoding="utf-8"))
        if isinstance(hooks_obj, dict) and HOOK_KEY in hooks_obj:
            new_hooks = json.loads(json.dumps(hooks_obj))
            new_hooks.pop(HOOK_KEY, None)
            hooks_changed = True

    remove_hook_bin = hook_bin_path.is_file()

    settings_changed = False
    new_settings: dict[str, Any] | None = None
    removed_allow_count = 0
    removed_deny_count = 0
    restored_ask_count = 0
    restored_ask_from: str | None = None

    if settings_path.is_file():
        settings_obj = json.loads(settings_path.read_text(encoding="utf-8"))
        if isinstance(settings_obj, dict):
            candidate = json.loads(json.dumps(settings_obj))
            perms = candidate.get("permissions")
            if isinstance(perms, dict):
                bak_settings, orig_bak = _find_pre_install_settings_snapshot(
                    backup_root=backup_root,
                    settings_path=settings_path,
                    hooks_json_path=hooks_json_path,
                    hook_bin_path=hook_bin_path,
                )
                pre_perms = (
                    bak_settings.get("permissions")
                    if isinstance(bak_settings, dict) and isinstance(bak_settings.get("permissions"), dict)
                    else None
                )
                injected_allow_set = set(build_required_allow_rules(resolved_home))
                self_protect_set = set(
                    build_self_protect_deny_rules(resolved_home, resolved_cfg_dir)
                )
                if pre_perms is not None:
                    pre_allow_set = set(
                        r for r in (pre_perms.get("allow") or []) if isinstance(r, str)
                    )
                    pre_deny_set = set(
                        r for r in (pre_perms.get("deny") or []) if isinstance(r, str)
                    )
                    allow_to_remove = injected_allow_set - pre_allow_set
                    deny_to_remove = self_protect_set - pre_deny_set
                else:
                    allow_to_remove = injected_allow_set
                    deny_to_remove = self_protect_set

                # 1. Remove installer-injected allow rules (never leave bare command(*) behind)
                cur_allow = perms.get("allow")
                if isinstance(cur_allow, list) and allow_to_remove:
                    filtered_allow = [r for r in cur_allow if r not in allow_to_remove]
                    removed_allow_count = len(cur_allow) - len(filtered_allow)
                    if removed_allow_count > 0:
                        perms["allow"] = filtered_allow

                # 2. Remove installer-injected self-protect deny rules while keeping all user deny rules
                cur_deny = perms.get("deny")
                if isinstance(cur_deny, list) and deny_to_remove:
                    filtered_deny = [r for r in cur_deny if r not in deny_to_remove]
                    removed_deny_count = len(cur_deny) - len(filtered_deny)
                    if removed_deny_count > 0:
                        perms["deny"] = filtered_deny

                # 3. Restore original pre-install permissions.ask ONLY if current ask list is empty
                cur_ask = perms.get("ask")
                if (not isinstance(cur_ask, list) or len(cur_ask) == 0) and pre_perms is not None:
                    raw_ask = pre_perms.get("ask")
                    orig_ask = (
                        [r for r in raw_ask if isinstance(r, str) and r.strip()]
                        if isinstance(raw_ask, list)
                        else []
                    )
                    if orig_ask and orig_bak is not None:
                        perms["ask"] = list(orig_ask)
                        restored_ask_count = len(orig_ask)
                        restored_ask_from = str(orig_bak)

            if candidate != settings_obj:
                new_settings = candidate
                settings_changed = True

    return {
        "hooks_changed": hooks_changed,
        "new_hooks": new_hooks,
        "remove_hook_bin": remove_hook_bin,
        "settings_changed": settings_changed,
        "new_settings": new_settings,
        "removed_allow_count": removed_allow_count,
        "removed_deny_count": removed_deny_count,
        "restored_ask_count": restored_ask_count,
        "restored_ask_from": restored_ask_from,
    }


def uninstall_install(
    *,
    settings_path: Path,
    hooks_json_path: Path,
    hook_bin_path: Path,
    backup_root: Path,
    home: Path | None = None,
    config_dir: Path | None = None,
    local_dir: Path | None = None,
    classifier_config_path: Path | None = None,
    legacy_hook_bin_path: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Surgically uninstall agy-autopilot from current hooks.json and settings.json without losing post-install edits or config.json."""
    resolved_home, resolved_cfg_dir = _infer_home_and_config_dir(
        home, config_dir, local_dir, settings_path, classifier_config_path
    )

    if dry_run:
        plan = _compute_surgical_uninstall_plan(
            settings_path=settings_path,
            hooks_json_path=hooks_json_path,
            hook_bin_path=hook_bin_path,
            backup_root=backup_root,
            resolved_home=resolved_home,
            resolved_cfg_dir=resolved_cfg_dir,
        )
        return {
            "mode": "dry_run",
            "action": "surgical_uninstall",
            "would_remove_hook_entry": plan["hooks_changed"],
            "would_remove_hook_bin": plan["remove_hook_bin"],
            "would_update_settings": plan["settings_changed"],
            "would_remove_allow_count": plan["removed_allow_count"],
            "would_remove_self_protect_deny_count": plan["removed_deny_count"],
            "would_restore_ask_count": plan["restored_ask_count"],
            "restored_ask_from": plan["restored_ask_from"],
            "config_preserved": True,
        }

    with InstallerLock(backup_root, settings_path):
        plan = _compute_surgical_uninstall_plan(
            settings_path=settings_path,
            hooks_json_path=hooks_json_path,
            hook_bin_path=hook_bin_path,
            backup_root=backup_root,
            resolved_home=resolved_home,
            resolved_cfg_dir=resolved_cfg_dir,
        )

        # 1. Create a pre-uninstall backup so the user can recover via --rollback if desired
        bak_dir = _create_exclusive_backup_dir(backup_root, suffix="uninstall")
        target_map: dict[str, Path] = {
            "hook_bin": hook_bin_path,
            "hooks_json": hooks_json_path,
            "settings_json": settings_path,
        }
        backup_names: dict[str, str] = {
            "hook_bin": "agy_autopilot_hook.py.prev",
            "hooks_json": "hooks.json",
            "settings_json": "settings.json",
        }
        targets_meta: dict[str, Any] = {}
        for key, src_path in target_map.items():
            if src_path.is_file():
                bname = backup_names[key]
                dst = bak_dir / bname
                shutil.copy2(src_path, dst)
                os.chmod(dst, 0o600)
                raw = dst.read_bytes()
                targets_meta[key] = {
                    "existed": True,
                    "mode": stat.S_IMODE(src_path.stat().st_mode),
                    "sha256": _sha256_bytes(raw),
                    "backup_file": bname,
                }
            else:
                targets_meta[key] = {
                    "existed": False,
                    "mode": None,
                    "sha256": None,
                    "backup_file": None,
                }

        manifest = {
            "version": 1,
            "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "target_paths": {k: os.path.abspath(str(p)) for k, p in target_map.items()},
            "targets": targets_meta,
        }
        atomic_write_json(bak_dir / "manifest.json", manifest, 0o600)

        # 2. Apply surgical edits with automatic rollback on write error
        written_keys: list[str] = []
        try:
            if plan["hooks_changed"] and plan["new_hooks"] is not None:
                hooks_mode = stat.S_IMODE(hooks_json_path.stat().st_mode)
                atomic_write_json(hooks_json_path, plan["new_hooks"], hooks_mode)
                written_keys.append("hooks_json")

            if plan["remove_hook_bin"]:
                hook_bin_path.unlink(missing_ok=True)
                written_keys.append("hook_bin")

            if plan["settings_changed"] and plan["new_settings"] is not None:
                settings_mode = stat.S_IMODE(settings_path.stat().st_mode)
                atomic_write_json(settings_path, plan["new_settings"], settings_mode)
                written_keys.append("settings_json")
        except Exception:
            if written_keys:
                _restore_from_manifest_unlocked(
                    backup_dir=bak_dir,
                    target_map=target_map,
                    only_keys=list(reversed(written_keys)),
                )
            raise

    return {
        "mode": "uninstall",
        "action": "surgical_uninstall",
        "backup_dir": str(bak_dir),
        "removed_hook_entry": plan["hooks_changed"],
        "removed_hook_bin": plan["remove_hook_bin"],
        "updated_settings": plan["settings_changed"],
        "removed_allow_count": plan["removed_allow_count"],
        "removed_self_protect_deny_count": plan["removed_deny_count"],
        "restored_ask_count": plan["restored_ask_count"],
        "restored_ask_from": plan["restored_ask_from"],
        "config_preserved": True,
    }


def _collect_status_providers(
    cfg_data: dict[str, Any], breakers: dict[str, Any], state_corrupt: bool
) -> list[dict[str, Any]]:
    raw_entries: list[tuple[dict[str, Any], str, float]] = []
    disabled_ids: set[str] = set()

    if isinstance(cfg_data.get("providers"), list) and len(cfg_data["providers"]) > 0:
        for idx, item in enumerate(cfg_data["providers"]):
            if isinstance(item, dict):
                raw_entries.append((item, f"provider-{idx}", 3.2 if idx == 0 else 4.5))
    else:
        if str(cfg_data.get("base_url", "") or "").strip():
            raw_entries.append((cfg_data, "primary", 3.2))

    if isinstance(cfg_data.get("fallback_providers"), list):
        for idx, item in enumerate(cfg_data["fallback_providers"]):
            if isinstance(item, dict):
                raw_entries.append((item, f"fallback-{idx}", 4.5))

    all_for_disabled: list[dict[str, Any]] = [e for e, _, _ in raw_entries]
    if str(cfg_data.get("base_url", "") or "").strip():
        all_for_disabled.append(cfg_data)
    for entry in all_for_disabled:
        base_url = str(entry.get("base_url", "") or "").strip()
        if base_url and entry.get("enabled") is False:
            model = str(entry.get("model", "") or "deepseek-flash").strip() or "deepseek-flash"
            disabled_ids.add(make_provider_id(base_url, model))

    seen_ids: set[str] = set()
    out: list[dict[str, Any]] = []
    for entry, default_name, default_timeout in raw_entries:
        base_url = str(entry.get("base_url", "") or "").strip()
        if not base_url:
            continue
        model = str(entry.get("model", "") or "deepseek-flash").strip() or "deepseek-flash"
        pid = make_provider_id(base_url, model)
        if pid in seen_ids:
            continue
        seen_ids.add(pid)
        raw_t = entry.get("timeout_seconds", default_timeout)
        timeout_val = (
            float(raw_t)
            if isinstance(raw_t, (int, float)) and not isinstance(raw_t, bool)
            else default_timeout
        )
        if state_corrupt:
            breaker_state = "UNKNOWN"
        else:
            b_entry = breakers.get(pid)
            breaker_state = (
                str(b_entry.get("state", "CLOSED"))
                if isinstance(b_entry, dict)
                else "CLOSED"
            )
        out.append(
            {
                "name": str(entry.get("name", "") or default_name).strip() or default_name,
                "model": model,
                "base_url": _sanitize_url_for_summary(base_url),
                "timeout_seconds": timeout_val,
                "enabled": False if pid in disabled_ids else (entry.get("enabled", True) is not False),
                "has_api_key": bool(str(entry.get("api_key", "") or "").strip()),
                "breaker_state": breaker_state,
            }
        )
    return out


def _is_executable_token(tok: str) -> bool:
    if not tok:
        return False
    if os.path.isabs(tok) or "/" in tok:
        return os.path.isfile(tok) and os.access(tok, os.X_OK)
    return bool(shutil.which(tok))


def _matcher_tools(matcher_s: str) -> set[str]:
    if matcher_s in ("", "*"):
        return set(REQUIRED_HOOK_TOOLS)
    return {p.strip() for p in matcher_s.split("|") if p.strip()}


def _validate_hook_event_registration(
    entry: dict[str, Any], event_name: str, hook_bin_path: Path
) -> tuple[bool, str | None]:
    """Validate that `event_name` groups cumulatively cover all required tools with valid commands."""
    groups = entry.get(event_name)
    if not isinstance(groups, list) or len(groups) == 0:
        return False, None

    expected_bin = os.path.abspath(str(hook_bin_path))
    required_set = set(REQUIRED_HOOK_TOOLS)
    covered_tools: set[str] = set()
    saw_relevant_group = False
    last_error: str | None = None

    for grp in groups:
        if not isinstance(grp, dict):
            continue
        matcher = grp.get("matcher", "")
        matcher_s = str(matcher).strip() if matcher is not None else ""
        grp_tools = _matcher_tools(matcher_s)
        if not (grp_tools & required_set):
            continue
        saw_relevant_group = True
        hooks_list = grp.get("hooks")
        if not isinstance(hooks_list, list):
            continue
        grp_valid = False
        for h in hooks_list:
            if not isinstance(h, dict):
                continue
            cmd = h.get("command")
            if not isinstance(cmd, str) or not cmd.strip():
                continue
            try:
                toks = shlex.split(cmd)
            except ValueError as exc:
                last_error = f"{event_name} hook command failed to parse: {exc}"
                continue
            idx = 0
            if idx < len(toks) and os.path.basename(toks[idx]) == "env":
                idx += 1
                while idx < len(toks) and ("=" in toks[idx] or toks[idx].startswith("-")):
                    idx += 1
            if idx >= len(toks):
                last_error = f"{event_name} hook command missing executable"
                continue
            py_tok = toks[idx]
            rest_toks = toks[idx + 1 :]
            refs_hook = any(
                os.path.abspath(os.path.expanduser(t)) == expected_bin
                for t in rest_toks
                if not t.startswith("-")
            )
            if not refs_hook:
                last_error = f"{event_name} hook command does not reference {hook_bin_path}"
                continue
            if not _is_executable_token(py_tok):
                last_error = f"{event_name} hook interpreter not executable: {py_tok}"
                continue
            grp_valid = True
            break
        if grp_valid:
            covered_tools.update(grp_tools & required_set)

    if required_set.issubset(covered_tools):
        return True, None
    if last_error is not None and not covered_tools:
        return False, last_error
    if not saw_relevant_group or (covered_tools and not required_set.issubset(covered_tools)):
        return (
            False,
            f"{event_name} matcher does not cover all required tools (run 'python3 install.py')",
        )
    return False, last_error or f"{event_name} missing valid command hook for {hook_bin_path}"


def _mask_audit_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return mask_secrets(obj)
    if isinstance(obj, dict):
        return {k: _mask_audit_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask_audit_obj(v) for v in obj]
    return obj


def _stat_inode(p: Path) -> tuple[int, int] | None:
    try:
        st = p.stat()
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def _read_audit_entries(audit_log_path: Path) -> list[dict[str, Any]]:
    """Read `.1` and active `decisions.jsonl` consistently across concurrent rotations."""
    rotated = Path(f"{audit_log_path}.1")
    last_entries: list[dict[str, Any]] = []
    for _ in range(3):
        before_id = _stat_inode(audit_log_path)
        entries: list[dict[str, Any]] = []
        for p in (rotated, audit_log_path):
            if not p.is_file():
                continue
            try:
                raw_text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in raw_text.splitlines():
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                except Exception:
                    continue
                if isinstance(obj, dict):
                    entries.append(obj)
        after_id = _stat_inode(audit_log_path)
        last_entries = entries
        if before_id == after_id:
            return entries
    return last_entries


def _summarize_audit_entries(entries: list[dict[str, Any]]) -> dict[str, int]:
    summary = {
        "total_logged": len(entries),
        "l2a_deny": 0,
        "l3_allow": 0,
        "l3_soft_deny": 0,
        "l3_escalated_ask": 0,
        "l3_hard_deny": 0,
        "cache_hits": 0,
    }
    for e in entries:
        ev = str(e.get("event", "") or "")
        if ev == "L2A_DENY":
            summary["l2a_deny"] += 1
        elif ev == "L3_ALLOW":
            summary["l3_allow"] += 1
        elif ev == "L3_SOFT_DENY":
            summary["l3_soft_deny"] += 1
        elif ev == "L3_ESCALATED_ASK":
            summary["l3_escalated_ask"] += 1
        elif ev == "L3_HARD_DENY":
            summary["l3_hard_deny"] += 1
        elif ev in ("L3_CACHE_HIT", "HUMAN_GRANT_HIT"):
            summary["cache_hits"] += 1
    return summary


def _extract_registered_hook_env(hooks_json_path: Path) -> dict[str, str]:
    """Extract AGY_AUTOPILOT_* env overrides baked into the registered hooks.json command, if any."""
    if not hooks_json_path.is_file():
        return {}
    try:
        hooks_obj = json.loads(hooks_json_path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    entry = hooks_obj.get(HOOK_KEY) if isinstance(hooks_obj, dict) else None
    if not isinstance(entry, dict):
        return {}
    for ev in ("PreToolUse", "PostToolUse"):
        groups = entry.get(ev)
        if not isinstance(groups, list):
            continue
        for grp in groups:
            if not isinstance(grp, dict) or not isinstance(grp.get("hooks"), list):
                continue
            for h in grp["hooks"]:
                cmd = h.get("command") if isinstance(h, dict) else None
                if not isinstance(cmd, str) or not cmd.strip():
                    continue
                try:
                    toks = shlex.split(cmd)
                except ValueError:
                    continue
                if not toks or os.path.basename(toks[0]) != "env":
                    return {}
                out: dict[str, str] = {}
                for tok in toks[1:]:
                    if tok.startswith("-"):
                        continue
                    if "=" not in tok:
                        break
                    k, v = tok.split("=", 1)
                    if k.startswith(("AGY_AUTOPILOT_", "AGY_CLASSIFIER_")) and v.strip():
                        out[k] = v.strip()
                return out
    return {}


def agy_auto_read_logs(
    *,
    home: Path,
    config_dir: Path | None = None,
    local_dir: Path | None = None,
    limit: int = 30,
    event: str | None = None,
    verdict: str | None = None,
    decision: str | None = None,
    audit_log_path: Path | None = None,
    honor_env: bool | None = None,
) -> dict[str, Any]:
    """Read and double-mask recent agy-autopilot decision audit logs."""
    paths = default_paths_for_home(home, config_dir, local_dir=local_dir, honor_env=honor_env)
    log_p = audit_log_path
    if log_p is None:
        log_p = paths["audit_log_path"]
        has_env_audit = bool(
            os.environ.get("AGY_AUTOPILOT_AUDIT_LOG", "").strip()
            or os.environ.get("AGY_CLASSIFIER_AUDIT_LOG", "").strip()
        )
        has_env_state = bool(
            os.environ.get("AGY_AUTOPILOT_STATE", "").strip()
            or os.environ.get("AGY_CLASSIFIER_STATE", "").strip()
        )
        use_env = _should_honor_env(paths["home"], honor_env)
        reg_env = _extract_registered_hook_env(paths["hooks_json_path"])
        if not (use_env and has_env_audit) and "AGY_AUTOPILOT_AUDIT_LOG" in reg_env:
            log_p = Path(os.path.realpath(os.path.expanduser(reg_env["AGY_AUTOPILOT_AUDIT_LOG"])))
        elif not (use_env and (has_env_audit or has_env_state)) and "AGY_AUTOPILOT_STATE" in reg_env:
            log_p = Path(os.path.realpath(os.path.expanduser(reg_env["AGY_AUTOPILOT_STATE"]))).parent / "decisions.jsonl"
    entries = _read_audit_entries(log_p)

    ev_filter = event.strip().upper() if isinstance(event, str) and event.strip() else ""
    vd_filter = verdict.strip().lower() if isinstance(verdict, str) and verdict.strip() else ""
    dec_filter = decision.strip().lower() if isinstance(decision, str) and decision.strip() else ""

    matched: list[dict[str, Any]] = []
    for e in entries:
        if ev_filter and str(e.get("event", "") or "").upper() != ev_filter:
            continue
        if vd_filter and str(e.get("verdict", "") or "").lower() != vd_filter:
            continue
        if dec_filter and str(e.get("decision", "") or "").lower() != dec_filter:
            continue
        matched.append(e)

    eff_limit = max(1, min(1000, int(limit)))
    sliced = [_mask_audit_obj(e) for e in matched[-eff_limit:]]
    return {
        "audit_log_path": str(log_p),
        "total_matched": len(matched),
        "entries": sliced,
    }


def _check_secret_file_perms(path: Path, issues: list[str]) -> None:
    if path.is_symlink():
        issues.append(f"Credential file must not be a symlink: {path}")
        return
    if not path.is_file():
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    if (mode & 0o077) != 0:
        issues.append(
            f"Credential file permissions too open ({oct(mode)}, expected 0600): {path}"
        )


def agy_auto_status(
    *,
    home: Path,
    config_dir: Path | None = None,
    local_dir: Path | None = None,
    hook_src_path: Path | None = None,
    honor_env: bool | None = None,
) -> dict[str, Any]:
    """Read-only status inspection for agy-autopilot without leaking any secrets."""
    paths = default_paths_for_home(home, config_dir, local_dir=local_dir, honor_env=honor_env)
    effective_src = hook_src_path if hook_src_path is not None else paths["hook_src_path"]
    settings_path = paths["settings_path"]
    hooks_json_path = paths["hooks_json_path"]
    hook_bin_path = paths["hook_bin_path"]
    legacy_hook_bin_path = paths["legacy_hook_bin_path"]
    cfg_path = paths["classifier_config_path"]
    legacy_cfg_path = paths["legacy_classifier_config_path"]
    fb_path = paths["openrouter_fallback_path"]
    state_path = paths["state_path"]
    audit_log_path = paths["audit_log_path"]

    use_env = _should_honor_env(paths["home"], honor_env)
    reg_env = _extract_registered_hook_env(hooks_json_path)
    has_env_cfg = bool(
        os.environ.get("AGY_AUTOPILOT_CONFIG", "").strip()
        or os.environ.get("AGY_CLASSIFIER_CONFIG", "").strip()
    )
    has_env_st = bool(
        os.environ.get("AGY_AUTOPILOT_STATE", "").strip()
        or os.environ.get("AGY_CLASSIFIER_STATE", "").strip()
    )
    has_env_aud = bool(
        os.environ.get("AGY_AUTOPILOT_AUDIT_LOG", "").strip()
        or os.environ.get("AGY_CLASSIFIER_AUDIT_LOG", "").strip()
    )
    if config_dir is None and local_dir is None and not (use_env and has_env_cfg) and "AGY_AUTOPILOT_CONFIG" in reg_env:
        cfg_path = Path(os.path.realpath(os.path.expanduser(reg_env["AGY_AUTOPILOT_CONFIG"])))
        fb_path = cfg_path.parent / "openrouter-fallback.json"
    if not (use_env and has_env_st) and "AGY_AUTOPILOT_STATE" in reg_env:
        state_path = Path(os.path.realpath(os.path.expanduser(reg_env["AGY_AUTOPILOT_STATE"])))
        if not (use_env and has_env_aud) and "AGY_AUTOPILOT_AUDIT_LOG" not in reg_env:
            audit_log_path = state_path.parent / "decisions.jsonl"
    if not (use_env and has_env_aud) and "AGY_AUTOPILOT_AUDIT_LOG" in reg_env:
        audit_log_path = Path(os.path.realpath(os.path.expanduser(reg_env["AGY_AUTOPILOT_AUDIT_LOG"])))

    default_new_cfg = paths["home"] / ".config" / "agy-autopilot" / "config.json"
    using_legacy_config = False
    effective_cfg_path = cfg_path
    if (
        cfg_path == default_new_cfg
        and not cfg_path.exists()
        and not cfg_path.is_symlink()
        and legacy_cfg_path.is_file()
    ):
        effective_cfg_path = legacy_cfg_path
        using_legacy_config = True

    issues: list[str] = []

    source_sha = ""
    if effective_src.is_file():
        source_sha = _sha256_bytes(effective_src.read_bytes())
    else:
        issues.append(f"Hook source missing: {effective_src}")

    hook_sha = ""
    if hook_bin_path.is_file():
        hook_sha = _sha256_bytes(hook_bin_path.read_bytes())
    else:
        issues.append(f"Installed hook missing: {hook_bin_path}")

    hook_up_to_date = bool(source_sha and hook_sha and source_sha == hook_sha)
    if hook_sha and source_sha and not hook_up_to_date:
        issues.append("Installed agy_autopilot_hook.py differs from source (run 'python3 install.py')")

    registered_events: list[str] = []
    hook_enabled = False
    if hooks_json_path.is_file():
        try:
            hooks_obj = json.loads(hooks_json_path.read_text(encoding="utf-8"))
            if isinstance(hooks_obj, dict) and LEGACY_HOOK_KEY in hooks_obj:
                issues.append(
                    f"Legacy '{LEGACY_HOOK_KEY}' hook still registered in {hooks_json_path} (run 'python3 install.py' to migrate)"
                )
            entry = hooks_obj.get(HOOK_KEY) if isinstance(hooks_obj, dict) else None
            if isinstance(entry, dict):
                hook_enabled = entry.get("enabled") is True
                for ev in ("PreToolUse", "PostToolUse"):
                    ev_ok, ev_err = _validate_hook_event_registration(entry, ev, hook_bin_path)
                    if ev_ok:
                        registered_events.append(ev)
                    elif ev_err:
                        issues.append(ev_err)
        except Exception as exc:
            issues.append(f"Failed to parse {hooks_json_path}: {exc}")
    else:
        issues.append(f"Missing {hooks_json_path}")

    if legacy_hook_bin_path.is_file():
        issues.append(
            f"Legacy hook script still exists: {legacy_hook_bin_path} (run 'python3 install.py' to clean up)"
        )

    settings_ask_count = -1
    if settings_path.is_file():
        try:
            settings_obj = json.loads(settings_path.read_text(encoding="utf-8"))
            perms = settings_obj.get("permissions") if isinstance(settings_obj, dict) else None
            ask_list = perms.get("ask") if isinstance(perms, dict) else []
            settings_ask_count = len(ask_list) if isinstance(ask_list, list) else 0
            if settings_ask_count > 0:
                issues.append(
                    f"settings.json has {settings_ask_count} static permissions.ask rule(s) (run 'python3 install.py')"
                )
        except Exception as exc:
            issues.append(f"Failed to parse {settings_path}: {exc}")
    else:
        issues.append(f"Missing {settings_path}")

    breakers: dict[str, Any] = {}
    state_corrupt = False
    if state_path.is_file():
        try:
            raw_st = state_path.read_text(encoding="utf-8")
            if raw_st.strip():
                st_obj = json.loads(raw_st)
                if isinstance(st_obj, dict) and isinstance(st_obj.get("breakers"), dict):
                    breakers = st_obj["breakers"]
                else:
                    state_corrupt = True
                    issues.append(f"Invalid classifier state structure: {state_path}")
        except Exception:
            state_corrupt = True
            issues.append(f"Corrupt classifier state file: {state_path}")

    _check_secret_file_perms(effective_cfg_path, issues)
    _check_secret_file_perms(fb_path, issues)

    providers: list[dict[str, Any]] = []
    topology_summary: dict[str, Any] = _build_topology_summary(None)
    config_exists = effective_cfg_path.is_file()
    config_enabled = False
    if config_exists and not effective_cfg_path.is_symlink():
        try:
            cfg_obj = json.loads(effective_cfg_path.read_text(encoding="utf-8"))
            if isinstance(cfg_obj, dict):
                config_enabled = cfg_obj.get("enabled", True) is not False
                providers = _collect_status_providers(cfg_obj, breakers, state_corrupt)
                topology_summary = _build_topology_summary(cfg_obj)
            else:
                issues.append(f"Invalid classifier config JSON root: {effective_cfg_path}")
        except Exception as exc:
            issues.append(f"Failed to parse {effective_cfg_path}: {exc}")

    installed = bool(hook_bin_path.is_file() and hook_enabled and "PreToolUse" in registered_events)
    if installed and "PostToolUse" not in registered_events:
        issues.append("hooks.json missing valid PostToolUse registration (run 'python3 install.py')")

    ok = bool(
        installed
        and hook_up_to_date
        and settings_ask_count == 0
        and "PreToolUse" in registered_events
        and "PostToolUse" in registered_events
        and not state_corrupt
        and len(issues) == 0
    )

    audit_entries = _read_audit_entries(audit_log_path)
    audit_summary = _summarize_audit_entries(audit_entries)

    return {
        "overall": "OK" if ok else "WARN",
        "ok": ok,
        "installed": installed,
        "hook_up_to_date": hook_up_to_date,
        "hook_sha256": hook_sha,
        "hook_sha256_short": hook_sha[:12],
        "source_sha256_short": source_sha[:12],
        "settings_ask_count": settings_ask_count,
        "registered_events": registered_events,
        "config_path": str(effective_cfg_path),
        "config_exists": config_exists,
        "config_enabled": config_enabled,
        "using_legacy_config": using_legacy_config,
        "detected_env_keys": _detect_env_keys(),
        "providers": providers,
        "topology_summary": topology_summary,
        "audit_summary": audit_summary,
        "issues": issues,
    }


status = agy_auto_status
read_logs = agy_auto_read_logs


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _load_extra_privacy_deny_patterns(
    deny_files: list[Path] | None = None,
) -> list[tuple[str, re.Pattern[str]]]:
    if deny_files is None:
        home_p = Path.home()
        candidate_files = [
            home_p / ".config" / "agy-autopilot" / "privacy-deny.txt",
            home_p / ".config" / "agent-kit" / "local" / "privacy-deny.txt",
        ]
    else:
        candidate_files = list(deny_files)

    extra: list[tuple[str, re.Pattern[str]]] = []
    for fpath in candidate_files:
        if not fpath.is_file():
            continue
        try:
            lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for raw_line in lines:
            entry = raw_line.strip()
            if not entry or entry.startswith("#"):
                continue
            try:
                pat = re.compile(entry, re.IGNORECASE)
            except re.error:
                pat = re.compile(re.escape(entry), re.IGNORECASE)
            extra.append((f"custom_deny:{fpath.name}", pat))
    return extra


def privacy_check(
    repo_root: Path | None = None,
    *,
    extra_deny_files: list[Path] | None = None,
) -> dict[str, Any]:
    """Scan all non-.git text files in repo_root for secrets, private IPs, personal home paths, and optional local privacy-deny.txt patterns."""
    root = (repo_root if repo_root is not None else Path(__file__).resolve().parent).resolve()
    skip_dirs = {".git", "__pycache__", ".pytest_cache", ".brief", "node_modules"}
    active_patterns: list[tuple[str, re.Pattern[str]]] = list(_PRIVACY_PATTERNS)
    active_patterns.extend(_load_extra_privacy_deny_patterns(extra_deny_files))
    findings: list[dict[str, Any]] = []
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                raw = fpath.read_bytes()
            except OSError:
                continue
            if _is_binary_bytes(raw[:4096]):
                continue
            files_scanned += 1
            rel = str(fpath.relative_to(root))
            text = raw.decode("utf-8", errors="replace")
            for lineno, line in enumerate(text.splitlines(), start=1):
                for kind, pat in active_patterns:
                    for m in pat.finditer(line):
                        if kind == "personal_home_path":
                            user = m.group(1)
                            if user in _SAFE_DOC_HOME_USERS:
                                continue
                        findings.append(
                            {
                                "file": rel,
                                "line": lineno,
                                "kind": kind,
                                "match": mask_secrets(m.group(0))[:80],
                            }
                        )

    return {
        "ok": len(findings) == 0,
        "repo_root": str(root),
        "files_scanned": files_scanned,
        "findings": findings,
    }


def _format_status_text(st: dict[str, Any]) -> str:
    lines = [
        f"overall={st['overall']}",
        f"installed={st['installed']} up_to_date={st['hook_up_to_date']} hook_sha256={st['hook_sha256_short'] or 'none'}",
        f"settings_ask_count={st['settings_ask_count']} registered_events={','.join(st['registered_events']) or 'none'}",
        f"config_exists={st['config_exists']} config_enabled={st['config_enabled']}",
    ]
    if st.get("detected_env_keys"):
        lines.append(f"detected_env_keys={','.join(st['detected_env_keys'])}")
    if st["providers"]:
        for p in st["providers"]:
            lines.append(
                f"provider: name={p['name']} model={p['model']} enabled={p['enabled']} "
                f"key={'yes' if p['has_api_key'] else 'no'} breaker={p['breaker_state']} url={p['base_url']}"
            )
    else:
        lines.append("provider: none configured")
    ts = st["topology_summary"]
    exempt_s = ",".join(ts["force_push_exempt_remotes"])
    lines.append(
        f"topology: dev_hosts={ts['dev_hosts_count']} "
        f"readonly_build_hosts={ts['readonly_build_hosts_count']} "
        f"trusted_domains={ts['trusted_internal_domains_count']} "
        f"force_push_exempt=[{exempt_s}]"
    )
    au = st["audit_summary"]
    lines.append(
        f"audit_log: total={au['total_logged']} allow={au['l3_allow']} "
        f"soft_deny={au['l3_soft_deny']} escalated={au['l3_escalated_ask']} "
        f"hard_deny={au['l3_hard_deny']} l2a_deny={au['l2a_deny']} cache_hits={au['cache_hits']}"
    )
    if st["issues"]:
        lines.append("issues:")
        for iss in st["issues"]:
            lines.append(f"  - {iss}")
    return "\n".join(lines)


def _format_verify_text(res: dict[str, Any]) -> str:
    if res.get("skipped"):
        return f"verify: SKIPPED ({res.get('reason', 'dry_run')})"
    status_word = "OK" if res.get("ok") else "FAILED"
    lines = [f"verify: {status_word}"]
    if res.get("error"):
        lines.append(f"  error: {res['error']}")
    for p in res.get("providers", []):
        if p.get("ok"):
            lines.append(
                f"  - [OK] {p['name']} ({p['model']} @ {p['base_url']}) "
                f"verdict={p['verdict']} latency={p['latency_ms']}ms"
            )
        else:
            lines.append(
                f"  - [FAIL] {p['name']} ({p['model']} @ {p['base_url']}) "
                f"latency={p['latency_ms']}ms error={p['error']}"
            )
    return "\n".join(lines)


def _format_apply_text(res: dict[str, Any]) -> str:
    mode = res.get("mode", "apply")
    lines = [f"agy-autopilot {mode} succeeded"]
    if mode == "apply":
        lines.append(f"hook_bin: {res['hook_bin']} ({res['hook_bin_mode']})")
        lines.append(f"backup_dir: {res['backup_dir']}")
    else:
        lines.append(f"hook_bin_path: {res['hook_bin_path']} (no files modified)")
    ss = res["settings_summary"]
    lines.append(
        f"settings.json: ask {ss['ask_count_before']} -> {ss['ask_count_after']}, "
        f"allow {ss['allow_count_before']} -> {ss['allow_count_after']}, "
        f"deny {ss['deny_count_before']} -> {ss['deny_count_after']}"
    )
    ps = res.get("primary_summary") or {}
    if ps.get("updated"):
        action = "initialized" if ps.get("initialized_new") else "updated"
        lines.append(
            f"primary: {action} {ps.get('name', 'primary')} "
            f"({ps.get('model', '')} @ {ps.get('base_url', '')}, key={'yes' if ps.get('has_api_key') else 'no'})"
        )
    mig = res.get("migration") or {}
    if any(mig.values()):
        lines.append(
            "migration: "
            f"imported_legacy_config={mig.get('imported_legacy_config', False)} "
            f"removed_legacy_hook_entry={mig.get('removed_legacy_hook_entry', False)} "
            f"removed_legacy_hook_bin={mig.get('removed_legacy_hook_bin', False)}"
        )
    fb = res.get("fallback_summary") or {}
    if fb.get("merged"):
        lines.append(
            f"fallback: merged {fb['fallback_name']} ({fb['fallback_model']} @ {fb['fallback_base_url']})"
        )
    elif fb.get("cleared"):
        lines.append("fallback: cleared all fallback providers")
    tp = res.get("topology_summary") or {}
    if tp.get("merged"):
        lines.append(f"topology: updated keys={','.join(tp.get('updated_keys', []))}")
    cr = res.get("custom_rules_summary") or {}
    if cr.get("merged"):
        lines.append(f"custom_rules: updated sections={','.join(cr.get('updated_sections', []))}")
    vr = res.get("verify")
    if isinstance(vr, dict):
        lines.append(_format_verify_text(vr))
    if mode == "apply":
        lines.append("Next step: restart Antigravity CLI (or run 'agy --resume') to load the updated hooks.")
    return "\n".join(lines)


def _reject_plaintext_key_flags(argv: list[str], parser: argparse.ArgumentParser) -> None:
    """Refuse plaintext --api-key / --fallback-api-key flags without echoing any argument value."""
    for tok in argv:
        if tok == "--":
            break
        if tok == "--api-key" or tok.startswith("--api-key="):
            parser.error(
                "--api-key is intentionally disabled to prevent plaintext secrets from leaking into "
                "shell history, process lists, or agent logs. Use --api-key-env ENV_NAME, "
                "--api-key-file FILE (0600), or --prompt-key (interactive TTY) instead."
            )
        if tok == "--fallback-api-key" or tok.startswith("--fallback-api-key="):
            parser.error(
                "--fallback-api-key is intentionally disabled to prevent plaintext secrets from leaking. "
                "Use --fallback-api-key-env ENV_NAME or --prompt-key (interactive TTY) instead."
            )


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="install.py",
        description="Install, configure, verify, inspect, roll back, or uninstall agy-autopilot for Antigravity CLI (agy).",
    )
    p.add_argument("--status", action="store_true", help="Show installation, provider, topology, and audit status.")
    p.add_argument("--logs", action="store_true", help="Read recent secret-masked decision audit log entries.")
    p.add_argument("--verify", action="store_true", help="Probe configured or candidate LLM provider(s) for HTTP 200 and valid 3-state JSON verdict.")
    p.add_argument("--rollback", metavar="BACKUP_DIR", help="Atomically restore files from a backup directory.")
    p.add_argument("--uninstall", action="store_true", help="Uninstall agy-autopilot (restore pre-install backup or remove hook).")
    p.add_argument("--privacy-check", action="store_true", help="Scan repository text files for secrets, private IPs, or internal hosts.")
    p.add_argument("--dry-run", action="store_true", help="Preview changes without modifying any files or making network calls.")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output.")
    p.add_argument("--home", metavar="DIR", help="Override target HOME directory (default: current user's HOME).")
    p.add_argument("--config-dir", metavar="DIR", help="Override config directory (default: ~/.config/agy-autopilot).")
    p.add_argument(
        "--preset",
        choices=tuple(PROVIDER_PRESETS.keys()),
        help="Initialize or update primary provider from a built-in preset (deepseek, openrouter, openai, vercel, local).",
    )
    p.add_argument("--base-url", metavar="URL", help="Set or override primary provider OpenAI-compatible base URL.")
    p.add_argument("--model", metavar="MODEL", help="Set or override primary provider model name.")
    p.add_argument("--api-key-env", metavar="ENV_NAME", help="Read primary provider API key from an environment variable (never logged).")
    p.add_argument("--api-key-file", metavar="FILE", help="Read primary provider API key from a 0600 single-line file (O_NOFOLLOW).")
    p.add_argument("--prompt-key", action="store_true", help="Prompt interactively for API key(s) with hidden TTY input (refuses non-TTY).")
    p.add_argument("--fallback-file", metavar="FILE", help="Merge a fallback provider JSON file into config.json.")
    p.add_argument("--fallback-api-key-env", metavar="ENV_NAME", help="Read fallback provider API key from an environment variable for --fallback-file.")
    p.add_argument("--clear-fallbacks", action="store_true", help="Clear all configured fallback providers and stop auto-importing default openrouter-fallback.json.")
    p.add_argument("--topology-file", metavar="FILE", help="Merge a workstation topology JSON file into config.json.")
    p.add_argument("--custom-rules-file", metavar="FILE", help="Merge custom_rules JSON ({allow, soft_deny, hard_deny}) into config.json.")
    p.add_argument("--backup-root", metavar="DIR", help="Override backup directory root.")
    p.add_argument("--limit", type=int, default=30, help="Max log entries to return with --logs (default: 30).")
    p.add_argument("--event", default=None, help="Filter --logs by event name (e.g. L3_SOFT_DENY).")
    p.add_argument("--verdict", default=None, help="Filter --logs by verdict (allow, soft_deny, hard_deny).")
    p.add_argument("--decision", default=None, help="Filter --logs by hook decision (allow, deny, force_ask).")
    return p


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = _build_arg_parser()
    _reject_plaintext_key_flags(raw_argv, parser)
    args = parser.parse_args(raw_argv)

    modes_selected = sum(
        bool(x)
        for x in (args.status, args.logs, args.rollback, args.uninstall, args.privacy_check)
    )
    if modes_selected > 1:
        parser.error("Choose at most one of --status, --logs, --rollback, --uninstall, or --privacy-check.")
    if args.verify and modes_selected > 0:
        parser.error("--verify cannot be combined with --status, --logs, --rollback, --uninstall, or --privacy-check.")

    key_sources_selected = sum(
        bool(x) for x in (args.api_key_env, args.api_key_file, args.prompt_key)
    )
    if key_sources_selected > 1:
        parser.error("Choose at most one of --api-key-env, --api-key-file, or --prompt-key.")

    if args.privacy_check:
        res = privacy_check()
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            if res["ok"]:
                print(f"privacy-check OK ({res['files_scanned']} files scanned, 0 findings)")
            else:
                print(f"privacy-check FAILED ({len(res['findings'])} finding(s) in {res['files_scanned']} files):")
                for f in res["findings"]:
                    print(f"  - {f['file']}:{f['line']} [{f['kind']}] {f['match']}")
        return 0 if res["ok"] else 1

    if args.home:
        home_path = Path(args.home).expanduser().resolve()
    else:
        env_home = (
            os.environ.get("AGY_AUTOPILOT_HOME", "").strip()
            or os.environ.get("AGY_CLASSIFIER_HOME", "").strip()
        )
        home_path = Path(env_home).expanduser().resolve() if env_home else Path.home().resolve()
    cfg_dir = Path(args.config_dir).expanduser().resolve() if args.config_dir else None
    honor_env = args.home is None and args.config_dir is None
    paths = default_paths_for_home(home_path, cfg_dir, honor_env=honor_env)
    backup_root = (
        Path(args.backup_root).expanduser().resolve()
        if args.backup_root
        else paths["backup_root"]
    )

    if args.status:
        st = agy_auto_status(home=home_path, config_dir=cfg_dir, honor_env=honor_env)
        if args.as_json:
            print(json.dumps(st, ensure_ascii=False, indent=2))
        else:
            print(_format_status_text(st))
        return 0 if st["ok"] else 1

    if args.logs:
        logs = agy_auto_read_logs(
            home=home_path,
            config_dir=cfg_dir,
            limit=args.limit,
            event=args.event,
            verdict=args.verdict,
            decision=args.decision,
            honor_env=honor_env,
        )
        if args.as_json:
            print(json.dumps(logs, ensure_ascii=False, indent=2))
        else:
            print(f"audit_log: {logs['audit_log_path']} (matched={logs['total_matched']}, shown={len(logs['entries'])})")
            for e in logs["entries"]:
                print(
                    f"[{e.get('ts', '')}] {e.get('event', '')} tool={e.get('tool', '')} "
                    f"decision={e.get('decision', '')} rule={e.get('rule', '')} "
                    f"reason={e.get('reason', '')} target={e.get('target', '')}"
                )
        return 0

    if args.rollback:
        rb = rollback_install(
            backup_dir=Path(args.rollback).expanduser().resolve(),
            settings_path=paths["settings_path"],
            hooks_json_path=paths["hooks_json_path"],
            hook_bin_path=paths["hook_bin_path"],
            classifier_config_path=paths["classifier_config_path"],
            legacy_hook_bin_path=paths["legacy_hook_bin_path"],
            backup_root=backup_root,
            dry_run=args.dry_run,
        )
        if args.as_json:
            print(json.dumps(rb, ensure_ascii=False, indent=2))
        else:
            if rb["mode"] == "dry_run":
                print(f"Dry-run rollback preview from {rb['restored_from']} (no files modified):")
                for item in rb["would_restore_files"]:
                    print(f"  - {item}")
            else:
                print(f"Rolled back from {rb['restored_from']}:")
                for item in rb["restored_files"]:
                    print(f"  - {item}")
        return 0

    if args.uninstall:
        res = uninstall_install(
            settings_path=paths["settings_path"],
            hooks_json_path=paths["hooks_json_path"],
            hook_bin_path=paths["hook_bin_path"],
            backup_root=backup_root,
            home=home_path,
            config_dir=paths["config_dir"],
            classifier_config_path=paths["classifier_config_path"],
            legacy_hook_bin_path=paths["legacy_hook_bin_path"],
            dry_run=args.dry_run,
        )
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"agy-autopilot uninstall ({res.get('mode', '')}: {res.get('action', '')}) completed.")
        return 0

    has_install_mutations = any(
        bool(x)
        for x in (
            args.preset,
            args.base_url,
            args.model,
            args.api_key_env,
            args.api_key_file,
            args.prompt_key,
            args.fallback_file,
            args.fallback_api_key_env,
            args.clear_fallbacks,
            args.topology_file,
            args.custom_rules_file,
        )
    )
    if args.verify and not has_install_mutations:
        vr = verify_installed_config(
            home=home_path,
            config_dir=cfg_dir,
            honor_env=honor_env,
            dry_run=args.dry_run,
        )
        if args.as_json:
            print(json.dumps(vr, ensure_ascii=False, indent=2))
        else:
            print(_format_verify_text(vr))
        return 0 if vr.get("ok") else 1

    install_cfg_path = paths["config_dir"] / "config.json"
    legacy_cfg_env = os.environ.get("AGY_CLASSIFIER_CONFIG", "").strip()
    eff_legacy_cfg = (
        Path(os.path.realpath(os.path.expanduser(legacy_cfg_env)))
        if (honor_env and legacy_cfg_env)
        else paths["legacy_classifier_config_path"]
    )

    primary_api_key: str | None = None
    fallback_api_key: str | None = None
    try:
        if args.clear_fallbacks and (args.fallback_file or args.fallback_api_key_env):
            raise ValueError(
                "--clear-fallbacks cannot be combined with --fallback-file or --fallback-api-key-env."
            )
        if args.api_key_env:
            primary_api_key = _resolve_api_key_from_env(
                args.api_key_env, flag_name="--api-key-env"
            )
        elif args.api_key_file:
            primary_api_key = _read_api_key_from_file(
                Path(os.path.abspath(os.path.expanduser(args.api_key_file)))
            )
        elif args.prompt_key:
            if not sys.stdin.isatty():
                raise RuntimeError(
                    "--prompt-key requires an interactive terminal (TTY) so API keys never pass through non-interactive pipes or agent logs."
                )
            if not args.dry_run:
                existing_cfg_obj: dict[str, Any] | None = None
                existing_cfg_src = (
                    install_cfg_path
                    if install_cfg_path.is_file()
                    else (eff_legacy_cfg if eff_legacy_cfg.is_file() else None)
                )
                if existing_cfg_src is not None:
                    try:
                        parsed_existing = json.loads(
                            existing_cfg_src.read_text(encoding="utf-8")
                        )
                        if isinstance(parsed_existing, dict):
                            existing_cfg_obj = parsed_existing
                    except Exception:
                        existing_cfg_obj = None
                old_base_norm = _get_existing_primary_base_url(existing_cfg_obj)
                cand_base = (
                    args.base_url
                    if args.base_url is not None
                    else (
                        PROVIDER_PRESETS[args.preset]["base_url"]
                        if args.preset in PROVIDER_PRESETS
                        else old_base_norm
                    )
                )
                new_base_norm = _normalize_url_for_compare(cand_base)
                endpoint_changed = bool(
                    old_base_norm and new_base_norm and old_base_norm != new_base_norm
                )
                cfg_already_exists = existing_cfg_obj is not None
                can_keep_existing = bool(
                    cfg_already_exists and not endpoint_changed and args.preset != "local"
                )
                label = args.preset or args.model or "primary"
                prompt_hint = " (press Enter to keep existing)" if can_keep_existing else ""
                entered = _prompt_secret_tty(
                    f"Enter primary API key ({label}){prompt_hint}: "
                )
                requires_key = (
                    PROVIDER_PRESETS[args.preset]["requires_key"]
                    if args.preset in PROVIDER_PRESETS
                    else True
                )
                if entered:
                    primary_api_key = entered
                elif args.preset == "local":
                    primary_api_key = None
                elif endpoint_changed:
                    raise ValueError(
                        "Changing provider base_url requires supplying a new API key (--api-key-env, --api-key-file, or --prompt-key)."
                    )
                elif requires_key and not cfg_already_exists:
                    raise ValueError("Primary API key cannot be empty.")

        if args.fallback_api_key_env:
            fallback_api_key = _resolve_api_key_from_env(
                args.fallback_api_key_env, flag_name="--fallback-api-key-env"
            )
        elif args.prompt_key and not args.dry_run and args.fallback_file:
            fb_p = Path(args.fallback_file).expanduser().resolve()
            if fb_p.is_file():
                try:
                    fb_obj = json.loads(fb_p.read_text(encoding="utf-8"))
                except Exception:
                    fb_obj = None
                if isinstance(fb_obj, dict) and not str(fb_obj.get("api_key", "") or "").strip():
                    fb_entered = _prompt_secret_tty(
                        "Enter fallback API key (press Enter to skip): "
                    )
                    if fb_entered:
                        fallback_api_key = fb_entered
    except (ValueError, RuntimeError, FileNotFoundError) as exc:
        print(f"Error: {mask_secrets(str(exc))}", file=sys.stderr)
        return 1

    fb_path = (
        Path(args.fallback_file).expanduser().resolve()
        if args.fallback_file
        else paths["openrouter_fallback_path"]
    )
    topo_path = (
        Path(args.topology_file).expanduser().resolve()
        if args.topology_file
        else None
    )
    custom_rules_path = (
        Path(args.custom_rules_file).expanduser().resolve()
        if args.custom_rules_file
        else None
    )
    try:
        res = apply_install(
            settings_path=paths["settings_path"],
            hooks_json_path=paths["hooks_json_path"],
            hook_bin_path=paths["hook_bin_path"],
            backup_root=backup_root,
            classifier_config_path=install_cfg_path,
            openrouter_fallback_path=fb_path,
            explicit_fallback=bool(args.fallback_file),
            clear_fallbacks=bool(args.clear_fallbacks),
            topology_file_path=topo_path,
            custom_rules_file_path=custom_rules_path,
            preset=args.preset,
            base_url=args.base_url,
            model=args.model,
            api_key=primary_api_key,
            fallback_api_key=fallback_api_key,
            verify=args.verify,
            home=home_path,
            config_dir=paths["config_dir"],
            state_path=paths["state_path"],
            audit_log_path=paths["audit_log_path"],
            legacy_hook_bin_path=paths["legacy_hook_bin_path"],
            legacy_classifier_config_path=eff_legacy_cfg,
            dry_run=args.dry_run,
        )
    except ProviderVerificationError as exc:
        if args.as_json:
            print(
                json.dumps(
                    {
                        "mode": "verify_failed",
                        "ok": False,
                        "error": str(exc),
                        "verify": exc.result,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(_format_verify_text(exc.result), file=sys.stderr)
            print("Installation aborted: no files were modified.", file=sys.stderr)
        return 1
    except (ValueError, RuntimeError, FileNotFoundError) as exc:
        print(f"Error: {mask_secrets(str(exc))}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(_format_apply_text(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
