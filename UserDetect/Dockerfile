FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . /app/userdetect/

# Create directories
RUN mkdir -p /app/userdetect/packages/pypi/uploads \
    /app/userdetect/packages/pypi/unzip \
    /app/userdetect/packages/npm/uploads \
    /app/userdetect/packages/npm/unzip \
    /app/userdetect/logs

# Set environment variables
ENV PYTHONPATH=/app/userdetect
ENV DOCKER_ENV=true
ENV API_HOST=0.0.0.0
ENV API_PORT=8003

# Expose port
EXPOSE 8003

# Switch working directory
WORKDIR /app/userdetect

# Run the application
CMD ["python", "api_server.py"]
