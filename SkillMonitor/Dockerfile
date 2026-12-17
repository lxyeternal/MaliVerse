FROM python:3.11-slim

# Install system dependencies (curl_cffi + git for ClawHub collector)
RUN apt-get update && apt-get install -y \
    curl \
    git \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Install Python dependencies BEFORE copying the code, so this layer is rebuilt only
# when requirements.txt changes, not on every code edit
# (no browser needed - curl_cffi handles TLS impersonation)
COPY requirements.txt /app/skillmonitor/
RUN pip install --upgrade pip \
    && pip install --no-cache-dir -r /app/skillmonitor/requirements.txt

# Copy SkillMonitor application code
COPY . /app/skillmonitor/

# Create necessary directories
RUN mkdir -p /app/skillmonitor/packages \
    /app/skillmonitor/logs \
    /app/skillmonitor/logs/reports

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV DOCKER_ENV=true
ENV PYTHONPATH=/app/skillmonitor

# MongoDB connection (can be overridden)
ENV MONGODB_URL=mongodb://mongodb:27017
ENV MONGO_DATABASE=intelliradar

# SkillGuard API connection
ENV SKILLGUARD_API_URL=http://skillguard:8004

# SkillMonitor configuration
ENV SKILLGUARD_SCAN_INTERVAL=7200

# Switch working directory
WORKDIR /app/skillmonitor

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD python -c "import pymongo; import requests; print('OK')" || exit 1

# Run both pipelines: incremental monitoring (foreground) + weekly fullscan (background)
CMD ["bash", "-c", "python start_fullscan.py >> /app/skillmonitor/logs/fullscan_loop.log 2>&1 & exec python start_monitoring.py"]
