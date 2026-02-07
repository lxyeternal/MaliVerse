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
