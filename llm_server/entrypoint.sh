#!/bin/bash
set -e

echo "[INIT] Starting container entrypoint..."

if command -v nvidia-smi &> /dev/null; then
    echo "[CHECK] Nvidia Driver found. GPU Status:"
    nvidia-smi --query-gpu=name,memory.total,memory.free --format=csv,noheader
else
    echo "[WARN] nvidia-smi not found. Running in CPU-only mode or Driver missing."
fi

# echo "[INIT] Checking model cache..."
# python3 -c "from app import download_and_preload_all_models; download_and_preload_all_models()"

# echo "[TEST] Running unit tests..."
# python3 -m unittest app.py

echo "[CHECK] Versioni librerie:"
python3 -c "import torch, transformers, accelerate, bitsandbytes; print(f'  torch {torch.__version__} | transformers {transformers.__version__} | accelerate {accelerate.__version__} | bitsandbytes {bitsandbytes.__version__}')" || true

export RUN_PRELOAD="${RUN_PRELOAD:-true}"

echo "[START] Starting Gunicorn WSGI Server..."
exec gunicorn --workers 1 \
              --threads 1 \
              --timeout 3000 \
              --bind 0.0.0.0:8900 \
              --access-logfile - \
              --error-logfile - \
              app:app