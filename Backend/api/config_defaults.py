"""Default values for the platform `settings` collection (config control plane).

Seeds the `settings` collection so the admin UI shows current state on a fresh DB.
Display/seed defaults only — until a service is wired to read a key, changing it
changes nothing at runtime. Every default mirrors today's behavior, so an
untouched config means the platform behaves exactly as before.
"""

# Each top-level key is one config "section" (one document in `settings`).
DEFAULT_SETTINGS = {
    # Per-context LLM provider/model. Credentials live in the per-provider blocks
    # of each service's llm_config.json; this only overrides which provider/model
    # is active. `userdetect` is the user-facing context (can be a better model);
    # services pick it per-request via the `llm_context` field.
    # provider "custom" = the relay (中转站, credentials in secrets.providers.relay);
    # "openai" = official OpenAI (key in secrets.providers.openai). The `embedding`
    # entry selects the shared embedding backend (same model => vectors compatible).
    "llm": {
        "intelliradar": {"provider": "custom", "model": "gpt-5.5", "reasoning_mode": False},
        "pkgguard": {"provider": "custom", "model": "deepseek-v4-flash", "reasoning_mode": False},
        "skillguard": {"provider": "custom", "model": "deepseek-v4-flash", "reasoning_mode": False},
        "userdetect": {"provider": "custom", "model": "gpt-5.5", "reasoning_mode": False},
        "embedding": {"provider": "custom", "model": "text-embedding-3-large"},
    },

    # Per-pipeline scheduling. interval_sec = seconds between cycles (interval_days
    # for the weekly full scan). enabled=false pauses that pipeline at cycle boundary.
    "scheduler": {
        "intelliradar": {"enabled": True, "interval_sec": 600},
        "pkgmonitor_pypi_release": {"enabled": True, "interval_sec": 600},
        "pkgmonitor_pypi_update": {"enabled": True, "interval_sec": 600},
        "pkgmonitor_npm": {"enabled": True, "interval_sec": 600},
        # Daily cleanup of downloaded packages against the latest OSV. dry_run=True
        # by default so activation only logs what it would remove; flip to false
        # once verified. grace_days = keep everything this long before evaluating.
        "pkgmonitor_osv_cleanup": {
            "enabled": True, "interval_sec": 86400, "grace_days": 2, "dry_run": True,
        },
        "skillmonitor_incremental": {"enabled": True, "interval_sec": 7200},
        "skillmonitor_fullscan": {"enabled": True, "interval_days": 7},
        # Independent daily OSV vulnerability collection → vuln_advisories.
        "vuln_osv": {"enabled": True, "interval_sec": 86400},
    },

    # SkillMonitor incremental per-source toggle (SkillsMP is high-volume/costly —
    # can be disabled while ClawHub keeps running).
    "sources": {
        "skillmonitor": {"clawhub": True, "skillsmp": True, "skillhub": True, "skillssh": True},
    },

    # Per-tool enable/disable (need NO API config). Applied as a final filter in the
    # guard /detect endpoints — a disabled tool is dropped even if a client requests it.
    "detection_tools": {
        # `skillguard` governs the USER-facing path (UserDetect). The three
        # monitoring pipelines below are configured INDEPENDENTLY (each declares
        # its tool_profile to the SkillGuard /detect endpoint).
        "skillguard": {
            "skill_security_scan": True,
            "cisco_skill_scanner": False,
            "skillguard_scan": True,
            "clawdex": True,
        },
        # Monitoring pipelines: Cisco skill-scanner in static mode (no LLM) only.
        "skillguard_clawhub": {        # ClawHub incremental
            "skill_security_scan": False,
            "cisco_skill_scanner": True,
            "skillguard_scan": False,
            "clawdex": False,
        },
        "skillguard_skillsmp_inc": {   # SkillsMP incremental
            "skill_security_scan": False,
            "cisco_skill_scanner": True,
            "skillguard_scan": False,
            "clawdex": False,
        },
        "skillguard_skillsmp_full": {  # SkillsMP full scan
            "skill_security_scan": False,
            "cisco_skill_scanner": True,
            "skillguard_scan": False,
            "clawdex": False,
        },
        "skillguard_skillhub": {       # Tencent SkillHub catalogue sweep
            "skill_security_scan": False,
            "cisco_skill_scanner": True,
            "skillguard_scan": False,
            "clawdex": False,
        },
        "skillguard_skillssh": {       # skills.sh catalogue sweep
            "skill_security_scan": False,
            "cisco_skill_scanner": True,
            "skillguard_scan": False,
            "clawdex": False,
        },
        "pkgguard_pypi": {
            "pyguard": True,
            "bandit4mal": True,
            "pypiwarehouse": True,
            "ossgadget": True,
            "guarddog": True,
        },
        "pkgguard_npm": {
            "pyguard": True,
            "ossgadget": True,
            "guarddog": True,
        },
        # pyguard tier routing (see Docs/DETECTOR_EVOLUTION_LOOP.md). Tiers 1+2 decide
        # the confident cases; only the uncertain package pays for the analyst.
        #   high_confidence_rules   block rules taken as final, no analyst call
        #   analyst_may_clear_rules may the analyst overturn the other block rules
        #   review_only_needs_shape review_rule-only hits need a same-file shape to
        #                           escalate, otherwise ALLOW (replay: -44% analyst calls,
        #                           3/146 malicious lost)
        #   threshold               tier-2 cut; null = model default 0.9
        "pyguard_routing": {
            # False = static tiers only (rules + LightGBM), no Tier-3 LLM analyst
            "analyst": True,
            "high_confidence_rules": ["S4_install_time_network_ioc", "S1_hook_cmd_malicious", "S8_discord_token"],
            "analyst_may_clear_rules": True,
            "review_only_needs_shape": True,
            "threshold": None,
            # provenance x code-shape escalation (round 2): 0.58% FP for one recovered
            # package on the measured set — recorded on every report, OFF as a trigger
            "provenance_escalate": False,
        },
        # Static-slicer sizes = the analyst cost knob (chars handed to the RAG judge).
        # 2026-09-21: 12000/5000 measured 25 LLM calls and 436k tokens per analysed
        # package (09-16 baseline 14 / 154k); halved to bring cost toward parity.
        "pyguard_slicing": {
            "budget_chars": 6000,
            "fragment_chars": 2500,
            "max_fragments": 3,
            # Each fragment costs one API-modelling call + one RAG-judge call, ~10k fixed
            # tokens each, so the bill tracks the NUMBER of calls: batch a file's fragments
            # into one context, skip the judge when modelling found nothing, and cap the
            # files handed to the analyst.
            "batch_per_file": True,
            "skip_judge_on_empty": True,
            "max_files": 10,
        },
    },

    # LLM price list for the cost dashboard (USD per 1M tokens unless currency=CNY,
    # which is converted via usd_per_cny). DeepSeek prices are the relay (中转站)
    # rates in RMB; GPT/Claude are official USD. All editable from the admin console
    # — update a rate here and the dashboard recomputes.
    # NOTE: gpt-5.4-pro is intentionally omitted — it only works via the Responses
    # API, not the Chat Completions API our clients use, so it is not selectable.
    # input/output/cache are per 1M tokens. `cache` = price of a cached (prompt-cache
    # hit) input token — much cheaper than a fresh input token. DeepSeek = relay RMB
    # rates (cache from the 中转站 listing); GPT/Claude = official USD (cache ≈ 10% of
    # input, the standard cache-read discount). All editable from the admin console.
    "pricing": {
        "usd_per_cny": 7.2,
        "models": {
            "deepseek-v4-flash":      {"input": 1.0,  "output": 2.0,   "cache": 0.02, "currency": "CNY"},
            "deepseek-v4-pro":        {"input": 12.0, "output": 24.0,  "cache": 0.1,  "currency": "CNY"},
            "gpt-5.5":                {"input": 5.0,  "output": 30.0,  "cache": 0.5,  "currency": "USD"},
            "gpt-5.4":                {"input": 2.5,  "output": 15.0,  "cache": 0.25, "currency": "USD"},
            "gpt-5.4-mini":           {"input": 0.75, "output": 4.5,   "cache": 0.075,"currency": "USD"},
            "claude-opus-4-8":        {"input": 5.0,  "output": 25.0,  "cache": 0.5,  "currency": "USD"},
            "claude-opus-4-7":        {"input": 5.0,  "output": 25.0,  "cache": 0.5,  "currency": "USD"},
            "claude-sonnet-4-6":      {"input": 3.0,  "output": 15.0,  "cache": 0.3,  "currency": "USD"},
            "text-embedding-3-large": {"input": 0.13, "output": 0.0,   "cache": 0.0,  "currency": "USD"},
        },
    },

    # Service endpoints editable at runtime from the console (no rebuild).
    "endpoints": {},

    # Log retention: the backend deletes log files older than retention_days once
    # a day (when auto_cleanup is on). Admins can also clear per-service logs on
    # demand from the console. Default ~1 month.
    "logs": {
        "retention_days": 30,
        "auto_cleanup": True,
    },

    # Sensitive values, masked in API responses.
    "secrets": {
        "aikido_cookies": {},
        "llm_api_keys": {},
        # Centralized provider credentials (the "4 modes"): `relay` is the 中转站
        # (custom provider, serves all chat + embedding models), `openai` is the
        # official OpenAI direct key. Set once here; every service reads them at
        # runtime. Empty by default => services fall back to their file config.
        "providers": {
            "relay": {"base_url": "", "api_key": ""},
            "openai": {"api_key": ""},
        },
    },
}

# Sections whose values are masked when read through the admin API.
SECRET_SECTIONS = {"secrets"}
