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

# Copy SkillMonitor application code
COPY . /app/skillmonitor/

# Install pinned Chrome
COPY drivers/chrome-linux64.zip /tmp/chrome-linux64.zip
RUN mkdir -p /opt/google \
    && unzip -q /tmp/chrome-linux64.zip -d /opt/google \
    && ln -sf /opt/google/chrome-linux64/chrome /usr/bin/google-chrome \
    && rm -f /tmp/chrome-linux64.zip

# Set ChromeDriver execution permissions
RUN chmod +x /app/skillmonitor/drivers/linux/chromedriver

# Install Python dependencies (no detection tools needed)
RUN pip install --upgrade pip \
    && pip install --no-cache-dir pymongo requests loguru selenium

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
ENV SKILLGUARD_SCAN_INTERVAL=600

# Switch working directory
WORKDIR /app/skillmonitor

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD python -c "import pymongo; import requests; print('OK')" || exit 1

# Run monitoring service
CMD ["python", "start_monitoring.py"]
