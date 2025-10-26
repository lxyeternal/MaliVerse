FROM python:3.11-slim

# Install system dependencies including Chrome prerequisites
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    gnupg \
    lsb-release \
    ca-certificates \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Install Google Chrome using modern GPG key management
RUN wget -q -O - https://dl.google.com/linux/linux_signing_key.pub | gpg --dearmor -o /usr/share/keyrings/googlechrome-linux-keyring.gpg \
    && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/googlechrome-linux-keyring.gpg] http://dl.google.com/linux/chrome/deb/ stable main" > /etc/apt/sources.list.d/google-chrome.list \
    && apt-get update \
    && apt-get install -y google-chrome-stable \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy requirements and install Python dependencies
COPY requirements.txt .

# Upgrade pip to latest version
RUN pip install --upgrade pip

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy Monitor application code
COPY . /app/monitor/

# Set execute permissions for ChromeDriver binaries
RUN chmod +x /app/monitor/drivers/linux/chromedriver 2>/dev/null || true \
    && chmod +x /app/monitor/drivers/macos/chromedriver 2>/dev/null || true

# Configure Chrome for container environment
RUN groupadd -r chrome && useradd -r -g chrome -G audio,video chrome \
    && mkdir -p /home/chrome && chown -R chrome:chrome /home/chrome

# Create necessary directories for package storage and logs
RUN mkdir -p /app/monitor/packages/releasepkgs \
    /app/monitor/packages/updatepkgs \
    /app/monitor/packages/unzip \
    /app/monitor/logs

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV DOCKER_ENV=true
ENV PYTHONPATH=/app/monitor

# Set MongoDB and PyGuard connection (can be overridden)
ENV MONGODB_URL=mongodb://mongodb:27017
ENV DATABASE_NAME=intelliradar
ENV PYGUARD_API_URL=http://pyguard:8001

# Switch working directory
WORKDIR /app/monitor

# Health check - verify imports work
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD python -c "import pymongo; import requests; import selenium; print('OK')" || exit 1

# Run monitoring service
CMD ["python", "start_monitoring.py"]

