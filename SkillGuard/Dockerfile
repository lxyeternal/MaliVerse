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

# Copy SkillGuard application code
COPY . /app/skillguard/

# Install Python dependencies
RUN pip install --upgrade pip \
    && pip install --no-cache-dir -r /app/skillguard/requirements.txt \
    && pip install --no-cache-dir --no-build-isolation /app/skillguard/tools/skill-security-scan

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
ENV ENABLE_LLM_GUARD=false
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
