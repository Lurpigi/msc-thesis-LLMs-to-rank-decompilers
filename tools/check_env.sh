#!/usr/bin/env bash
# Verifica dei prerequisiti in Linux/WSL2. Uso: bash tools/check_env.sh
ok=1
check() { if eval "$2" >/dev/null 2>&1; then echo "[OK]   $1 $3"; else echo "[FAIL] $1 $3"; ok=0; fi; }

echo "== Hardware =="
if command -v nvidia-smi >/dev/null; then
  nvidia-smi --query-gpu=name,memory.total --format=csv,noheader
  vram=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits | head -1)
  check "VRAM >= 12 GB" "[ ${vram:-0} -ge 12000 ]" "(${vram} MiB)"
else echo "[FAIL] nvidia-smi non trovato"; ok=0; fi
ram=$(free -g | awk '/Mem:/{print $2}')
check "RAM per Linux/WSL >= 20 GB" "[ ${ram:-0} -ge 20 ]" "(${ram} GB; in WSL si imposta con memory= in .wslconfig, consigliato 24GB)"
echo "Disco libero qui: $(df -h . | awk 'NR==2{print $4}')"

echo; echo "== Software =="
check "docker" "docker version" "$(docker version --format '{{.Server.Version}}' 2>/dev/null)"
check "docker compose" "docker compose version" "$(docker compose version --short 2>/dev/null)"
check "just" "command -v just" ""
check "git" "command -v git" ""
check "python3" "command -v python3" ""

echo; echo "== GPU dentro Docker =="
check "docker --gpus all" "docker run --rm --gpus all nvidia/cuda:12.1.1-base-ubuntu22.04 nvidia-smi -L" ""

echo; echo "== Repository =="
check ".env presente" "[ -f .env ]" "(cp .env.example .env)"
check "Dataset costruito" "[ -d Dataset_maker/Dataset/binary ]" "(se manca: just dataset)"
check "fine riga LF negli script" "! grep -l $'\r' llm_server/entrypoint.sh Dataset_maker/run.sh dogbolt/*.sh" ""

[ $ok = 1 ] && echo -e "\nTutto pronto." || echo -e "\nCi sono controlli falliti."
