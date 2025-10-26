#!/bin/bash

# IntelliRadar scheduled collection task script
# Wraps main.py calls for scheduled execution

set -e

echo "🕷️  IntelliRadar scheduled collection task starting..."
echo "Time: $(date)"
echo "====================================="

cd /app

export PYTHONPATH=/app:$PYTHONPATH

echo "🚀 Starting scheduled threat intelligence collection service..."
python3 main.py schedule

echo "====================================="
echo "⚠️  Scheduled collection service stopped: $(date)"
echo ""
