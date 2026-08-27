# MaliVerse Project Development Guidelines

## Git Commit Rules (NON-NEGOTIABLE)

When committing and pushing code to GitHub:

- **NEVER** include "Claude", "claude", "AI assistant", or any AI tool name in commit messages
- **NEVER** add `Co-Authored-By: Claude` or any AI co-author trailer
- **NEVER** mention AI assistance in commit messages, PR descriptions, or code comments
- Commit messages must be written as if authored solely by the developer
- Keep commit messages concise and focused on the "what" and "why" of the change

## Core Rule: Containerized Development Environment

This project uses Docker containerized deployment. All code is modified on the **host machine**, while services run in **containers**.

**Code changes require rebuilding images and restarting containers to take effect!**

## Runtime Config: DB-driven via the admin console (NO rebuild)

LLM models/providers/keys, pipeline schedules, detection-tool toggles, pricing, log retention, and secrets are **NOT in config files** — they live in the MongoDB `settings` collection and are edited from the admin frontend **Platform Config** (`/admin/config`, admin-only). Config changes apply **live (~30s cache), no rebuild**; only CODE changes need a rebuild.

- Each service reads settings via its own `runtime_config.py` (cache+TTL, falls back to defaults). Defaults live in `Backend/api/config_defaults.py`, seeded at backend startup by `ensure_default_settings` (idempotent — only seeds MISSING top-level sections; new nested keys must be seeded manually via mongosh).
- **No `llm_config.json` for PkgGuard / SkillGuard / IntelliRadar** (deleted) — all LLM config comes from the DB. **Do NOT reintroduce them.** (LLMService keeps its own.)
- Provider `custom` = the relay (中转站, `https://api.umodelverse.ai/v1`) which serves all chat + embedding models (incl. the Anthropic `/v1/messages` shape for Claude-Agent tools); `openai` = official. Credentials in `settings.secrets.providers` (`relay` {base_url,api_key}, `openai` {api_key}). aikido cookie in `settings.secrets.aikido_cookies`; GPU scanner URL (llm_guard) in `settings.endpoints.gpu_scanner_url`.
- LLM client per service = `<service>/utils/llm_client.py` (lowercase `utils`). PkgGuard & SkillGuard share the unified (nested-schema) client; IntelliRadar keeps its own flat-schema client (intentionally not unified). gpt-5.x / o-series need `max_completion_tokens` not `max_tokens` — handled by `_needs_completion_tokens`.
- Token usage + cost (input/output/**cached**) logged to the `llm_usage` collection; cost computed from `settings.pricing` (DeepSeek = relay RMB via `usd_per_cny`, GPT/Claude = official USD, with a `cache` rate per model); shown in the Cost tab. Cached-token counts come straight from the API (`usage.prompt_tokens_details.cached_tokens`).

## Data Sources & Detection Gating

- **ClawHub** = clawhub.ai REST API (`/api/v1/skills`, newest-first, incremental by `updatedAt` watermark). **SkillsMP** = skillsmp.com, behind a Cloudflare JS challenge → fetched via the **FlareSolverr** sidecar (`MaliVerse-FlareSolverr`); curl_cffi/cloudscraper alone get 403. SkillsMP full-scan enumerates via an occupation sweep (~988 occupation slugs scraped from `/occupations`, up to 5 pages × 100 per occupation — the API hard-caps per-filter depth; replaced the old category×keyword DFS).
- Detection tools are toggled **per pipeline** under `settings.detection_tools`: `skillguard` (UserDetect/user-facing), `skillguard_clawhub`, `skillguard_skillsmp_inc`, `skillguard_skillsmp_full`, `pkgguard_pypi`, `pkgguard_npm`. SkillGuard's `/detect` resolves the enabled set from the caller's `tool_profile`. `skillguard_scan` (Claude-Agent SDK, high token cost) is reserved for UserDetect only.

## Ops Gotchas

- `docker compose` (v2) works in the **foreground only** — NOT in background shells (PATH missing); same for `docker-compose` (v1). Long jobs: run detached **inside** the container (`docker exec -d`).
- Rebuilds can orphan tasks in `running`/`started` state — mark them terminal (`failed`/`error`) in the task collections; **never delete detection data** (pyguard_threats / skillguard_threats / packages / skills).
- SkillGuard's `reports/` dir bloats (1 JSON per scan, redundant with DB); admin **Logs** tab + daily retention manage log/disk growth.

## Module, Service, Image, Container Reference Table

| Module Directory | Service Name | Image Name | Container Name | Port |
|------------------|--------------|------------|----------------|------|
| `Backend/` | backend | maliverse_backend:latest | MaliVerse-Backend | 20001 |
| `Frontend/` | frontend | maliverse_frontend:latest | MaliVerse-Frontend | 443 |
| `PkgGuard/` | pkgguard | maliverse_pkgguard:latest | MaliVerse-PkgGuard | 8001 |
| `LLMService/` | llmservice | maliverse_llmservice:latest | MaliVerse-LLMService | 8002 |
| `IntelliRadar/` | intelliradar | maliverse_intelliradar:latest | MaliVerse-IntelliRadar | - |
| `PkgMonitor/` | pkgmonitor | maliverse_pkgmonitor:latest | MaliVerse-PkgMonitor | - |
| `UserDetect/` | userdetect | maliverse_userdetect:latest | MaliVerse-UserDetect | 8003 |
| `SkillGuard/` | skillguard | maliverse_skillguard:latest | MaliVerse-SkillGuard | 8004 |
| `SkillMonitor/` | skillmonitor | maliverse_skillmonitor:latest | MaliVerse-SkillMonitor | - |
| `Database/` | mongodb | mongo:7.0 | MaliVerse-Database | 27017 |

## After Code Changes

Rebuild the corresponding service after modifying code:

```bash
# Rebuild single service (recommended)
docker-compose up -d --build backend
docker-compose up -d --build frontend
docker-compose up -d --build pkgguard
docker-compose up -d --build llmservice
docker-compose up -d --build intelliradar
docker-compose up -d --build pkgmonitor
docker-compose up -d --build userdetect
docker-compose up -d --build skillguard
docker-compose up -d --build skillmonitor

# Rebuild multiple services
docker-compose up -d --build backend pkgguard

# Rebuild all services
docker-compose up -d --build
```

## Common Commands

```bash
# Check container status
docker-compose ps

# View service logs
docker-compose logs -f backend
docker-compose logs -f pkgguard

# Enter container for debugging
docker exec -it MaliVerse-Backend bash
docker exec -it MaliVerse-PkgGuard bash

# Stop all services
docker-compose down

# Full rebuild (clear cache)
docker-compose build --no-cache backend
```

## Public Access: Cloudflare Tunnel

Public access (`maliverse.org`, `www.maliverse.org`, `sbomsec.com`, `www.sbomsec.com`) is served **only** through a Cloudflare Tunnel. The server's public/egress IP is dynamic and **irrelevant** — the tunnel is an outbound connection from `cloudflared`. **Never point a domain at the server IP with an A record;** always use the proxied tunnel CNAME.

**Current setup (on the host, not in a container):**
- Active tunnel: `67792490-9354-41d7-85eb-2d07595d3912` (name `maliverse-new`).
- Runs as the systemd service `cloudflared`, **locally managed** via `/home/dev/.cloudflared/config-new.yml`.
- Ingress for all 4 hostnames → `http://localhost:443` (the frontend nginx serves plain **HTTP**; host `443` maps to container `80`). Using `https://` as the origin causes a TLS error → 502.
- Transport forced to **http2** (drop-in `/etc/systemd/system/cloudflared.service.d/protocol.conf`, `TUNNEL_TRANSPORT_PROTOCOL=http2`) because this cloud network drops sustained QUIC/UDP traffic.
- DNS: all hostnames are proxied CNAMEs → `<tunnel-id>.cfargotunnel.com`.

**To add or change a public hostname:** edit `/home/dev/.cloudflared/config-new.yml`, then `sudo systemctl restart cloudflared`. (It is NOT managed in the Cloudflare dashboard.) For `maliverse.org`, the DNS record must be edited in the Cloudflare dashboard — the host's `cert.pem` only authorizes the `sbomsec.com` zone, so `cloudflared tunnel route dns` only works for `sbomsec.*`.

**Troubleshooting "Bad gateway 502":**
1. Confirm the tunnel is connected and the origin is reachable: `journalctl -u cloudflared -n 20` and `curl -I http://localhost:443/` (expect 200).
2. **Intermittent / location-dependent 502 → check for duplicate connectors:** `cloudflared tunnel info <tunnel>`. A stale connector (e.g. an old/migrated server still running `cloudflared` with the same token) makes Cloudflare load-balance onto a dead origin. Stop `cloudflared` on the old host; if it is unreachable, rebuild the tunnel (create new tunnel → repoint DNS → switch systemd → delete old tunnel) since the token cannot be rotated from the CLI.
3. Verify externally: `for i in $(seq 5); do curl -s -o /dev/null -w "%{http_code}\n" https://www.maliverse.org/; done`.
