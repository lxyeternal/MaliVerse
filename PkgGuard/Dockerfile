# PkgGuard Docker - Python malware detection module
FROM python:3.11-slim-bookworm

# Install system dependencies for YARA and Python analysis tools
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    build-essential \
    automake \
    libtool \
    make \
    gcc \
    pkg-config \
    libssl-dev \
    libmagic-dev \
    libjansson-dev \
    flex \
    bison \
    ca-certificates \
    libicu72 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*
# libicu72: required by the .NET runtime (OSSGadget). Without it the ossgadget CLI
# FailFasts on startup with empty stdout, which used to be misread as "benign".

# Install .NET 8.0 Runtime for OSSGadget (direct binary, bypasses apt GPG/SHA1 issue)
RUN wget https://dot.net/v1/dotnet-install.sh -O /tmp/dotnet-install.sh \
    && chmod +x /tmp/dotnet-install.sh \
    && /tmp/dotnet-install.sh --channel 8.0 --runtime dotnet --install-dir /usr/share/dotnet \
    && rm /tmp/dotnet-install.sh \
    && ln -s /usr/share/dotnet/dotnet /usr/local/bin/dotnet

# Set .NET environment variables
ENV DOTNET_ROOT=/usr/share/dotnet
ENV PATH="${PATH}:/usr/share/dotnet"

# Install YARA from source (latest version)
RUN cd /tmp \
    && wget https://github.com/VirusTotal/yara/archive/refs/tags/v4.5.2.tar.gz \
    && tar -xzf v4.5.2.tar.gz \
    && cd yara-4.5.2 \
    && ./bootstrap.sh \
    && ./configure --enable-cuckoo --enable-magic \
    && make \
    && make install \
    && ldconfig \
    && cd / \
    && rm -rf /tmp/yara-4.5.2 /tmp/v4.5.2.tar.gz

# Install yara-python
RUN pip install --no-cache-dir yara-python

# PyGuard v2 (tools/pkg_detector) runtime deps, kept in their own layer so the heavy
# .NET / YARA layers above stay cached:
#   nodejs   - npm feature extractor (detector/jsparse/extract.js, acorn)
#   libgomp1 - OpenMP runtime required by the lightgbm wheel
RUN apt-get update && apt-get install -y --no-install-recommends nodejs libgomp1 \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy Python dependencies file
COPY requirements.txt .

# Upgrade pip to latest version
RUN pip install --upgrade pip

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy PkgGuard application code to /app/pkgguard/
COPY . /app/pkgguard/

# Set execute permissions for OSSGadget CLI (v0.2.38 unified binary)
RUN chmod +x /app/pkgguard/tools/OSSGadget/ossgadget 2>/dev/null || true

# Install pbr (required for bandit4mal installation)
RUN pip install --no-cache-dir pbr

# Install Bandit4mal from tools directory (already copied)
WORKDIR /app/pkgguard/tools/bandit4mal
RUN PBR_VERSION=1.0.0 pip install --no-cache-dir .

# Return to pkgguard directory
WORKDIR /app/pkgguard

# Install Claude Code CLI
RUN curl -fsSL https://claude.ai/install.sh | bash

# Set Python path to include pkgguard directory for relative imports
ENV PYTHONPATH=/app/pkgguard
ENV DOCKER_ENV=true
ENV PATH="/root/.local/bin:$PATH"

# Set MongoDB connection (can be overridden)
ENV MONGODB_URL=mongodb://mongodb:27017
ENV DATABASE_NAME=intelliradar

# Expose API port
EXPOSE 8001

# Health check - verify API server is running
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8001/health || exit 1

# Start API server
CMD ["python", "api_server.py"]