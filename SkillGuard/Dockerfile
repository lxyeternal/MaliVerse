FROM python:3.11-slim

# Install system dependencies and Chrome runtime deps
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    unzip \
    libnss3 \
    libatk-bridge2.0-0 \
    libxss1 \
    libgtk-3-0 \
    libasound2 \
    libdrm2 \
    libxdamage1 \
    libxrandr2 \
    libgl1 \
    fonts-liberation \
    libu2f-udev \
    libvulkan1 \
    libcups2 \
    libgbm1 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy SkillGuard application code
COPY . /app/skillguard/

# Install pinned Chrome (reuse IntelliRadar's chrome-linux64.zip)
COPY drivers/chrome-linux64.zip /tmp/chrome-linux64.zip
RUN mkdir -p /opt/google \
    && unzip -q /tmp/chrome-linux64.zip -d /opt/google \
    && ln -sf /opt/google/chrome-linux64/chrome /usr/bin/google-chrome \
    && rm -f /tmp/chrome-linux64.zip

# Set ChromeDriver execution permissions
RUN chmod +x /app/skillguard/drivers/linux/chromedriver

# Install Python dependencies
RUN pip install --upgrade pip \
    && pip install --no-cache-dir pymongo requests loguru selenium \
    && pip install --no-cache-dir --no-build-isolation /app/skillguard/tools/skill-security-scan

# Create necessary directories
RUN mkdir -p /app/skillguard/packages \
    /app/skillguard/logs \
    /app/skillguard/logs/reports

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV DOCKER_ENV=true
ENV PYTHONPATH=/app/skillguard

# MongoDB connection (can be overridden)
ENV MONGODB_URL=mongodb://mongodb:27017
ENV MONGO_DATABASE=intelliradar

# SkillGuard configuration
ENV SKILLGUARD_SCAN_INTERVAL=3600
ENV ENABLE_SECURITY_SCAN=true
ENV ENABLE_LLM_GUARD=false
ENV TEST_PAGES=10

# Switch working directory
WORKDIR /app/skillguard

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD python -c "import pymongo; import requests; print('OK')" || exit 1

# Run monitoring service
CMD ["python", "start_monitoring.py"]
