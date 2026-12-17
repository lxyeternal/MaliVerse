FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    curl \
    git \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Install Claude Code CLI
RUN curl -fsSL https://claude.ai/install.sh | bash

# Set working directory
WORKDIR /app

# Install Python dependencies BEFORE copying the code: this layer is rebuilt only
# when one of these three inputs changes, not on every code edit (it installs
# ~1.3 GB of packages).
COPY requirements.txt constraints.txt /app/skillguard/
COPY tools/skill-security-scan /app/skillguard/tools/skill-security-scan
RUN pip install --upgrade pip \
    && pip install --no-cache-dir -r /app/skillguard/requirements.txt -c /app/skillguard/constraints.txt \
    && pip install --no-cache-dir --no-build-isolation -c /app/skillguard/constraints.txt \
       /app/skillguard/tools/skill-security-scan

# Copy SkillGuard application code
COPY . /app/skillguard/

# Create necessary directories
RUN mkdir -p /app/skillguard/packages \
    /app/skillguard/logs \
    /app/skillguard/logs/reports \
    /root/.claude

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV DOCKER_ENV=true
ENV PYTHONPATH=/app/skillguard
ENV PATH="/root/.local/bin:$PATH"

# Detection configuration
ENV ENABLE_SECURITY_SCAN=true
ENV ENABLE_CISCO_SKILL_SCANNER=true
ENV ENABLE_SKILLGUARD_SCAN=false

# API configuration
ENV API_HOST=0.0.0.0
ENV API_PORT=8004

# Switch working directory
WORKDIR /app/skillguard

# Expose API port
EXPOSE 8004

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl -f http://localhost:8004/health || exit 1

# Run API server
CMD ["python", "api_server.py"]
