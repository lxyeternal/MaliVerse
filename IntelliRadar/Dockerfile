# IntelliRadar Docker - Crawler and intelligence collection
FROM python:3.11-slim

# Install system dependencies and Chrome runtime deps
RUN apt-get update && apt-get install -y \
    curl \
    git \
    wget \
    gnupg \
    lsb-release \
    ca-certificates \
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

# Install Claude Code CLI
RUN curl -fsSL https://claude.ai/install.sh | bash

# Set working directory
WORKDIR /app

# Copy dependency file
COPY requirements.txt .

# Upgrade pip and install Python dependencies
RUN pip install --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy pinned Chrome build
COPY drivers/chrome-linux64.zip /tmp/chrome-linux64.zip

# Install pinned Google Chrome (v142)
RUN mkdir -p /opt/google \
    && unzip -q /tmp/chrome-linux64.zip -d /opt/google \
    && ln -sf /opt/google/chrome-linux64/chrome /usr/bin/google-chrome \
    && rm -f /tmp/chrome-linux64.zip

# Copy application code
COPY . /app/intelliradar

# Set ChromeDriver execution permissions
RUN chmod +x /app/intelliradar/drivers/linux/chromedriver \
    && chmod +x /app/intelliradar/drivers/macos/chromedriver

# Configure Chrome user
RUN groupadd -r chrome && useradd -r -g chrome -G audio,video chrome \
    && mkdir -p /home/chrome && chown -R chrome:chrome /home/chrome

# Set environment variables
ENV MONGODB_URL=mongodb://mongodb:27017
ENV DATABASE_NAME=intelliradar
ENV PYTHONPATH=/app/intelliradar
ENV PATH="/root/.local/bin:$PATH"

# Switch working directory
WORKDIR /app/intelliradar

# Default command: run scheduled collection tasks
CMD ["python3", "main.py", "schedule"]
