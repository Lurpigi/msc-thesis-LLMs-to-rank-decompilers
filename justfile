set dotenv-load

# Elenco dei comandi
default:
    @just --list

# --- Verifiche ---

# Mostra la macchina scelta e le sue impostazioni
machine:
    @echo "MACHINE=${MACHINE:-default}"
    @cat "config/machines/${MACHINE:-default}.env"

# Controlla hardware, Docker, GPU nei container, .env e dataset
check:
    bash tools/check_env.sh

# Smoke test del server LLM (/score, /loss, /generate per ogni modello)
smoke:
    python3 tools/smoke_test_llm.py http://localhost:8900

# Smoke test senza /generate (piu' veloce)
smoke-fast:
    python3 tools/smoke_test_llm.py http://localhost:8900 --no-generate

# --- Pipeline ---

# Costruisce il dataset OSS-Fuzz (lungo, container privilegiato)
dataset:
    docker compose up -d --build dataset-maker && docker compose logs -f dataset-maker

# Avvia il server LLM sulla porta 8900
server:
    docker compose up --build -d llm-server

# Log del server LLM
server-logs:
    docker compose logs -f llm-server

# Benchmark Ghidra PR vs base (configurazione da .env)
ghidra_bench:
    UID_GID="$(id -u):$(id -g)" docker compose up --build -d ghidra-bench && docker compose logs -f ghidra-bench

# Riproduzione rapida: solo PR 8587 sui 7 binari del report di Gigi, output separato
repro-8587:
    GHIDRA_PRS=8587 BINARIES_LIST=/app/scripts/binlists/repro_8587.txt GHIDRA_OUTPUTS=./ghidra_bench/outputs_repro \
    UID_GID="$(id -u):$(id -g)" docker compose up --build -d ghidra-bench && docker compose logs -f ghidra-bench

# Confronta la riproduzione con il report originale
compare-8587:
    python3 tools/compare_reports.py ghidra_bench/outputs/reports/8587.json ghidra_bench/outputs_repro/reports/8587.json

# Scarica le decompilazioni da dogbolt.org
dogbolt:
    UID_GID="$(id -u):$(id -g)" docker compose up --build -d dogbolt && docker compose logs -f dogbolt

# Benchmark tra decompilatori
dogbolt_bench:
    UID_GID="$(id -u):$(id -g)" docker compose up --build -d dogbolt-bench && docker compose logs -f dogbolt-bench

# Viewer dei report su http://localhost:8501
view:
    docker compose up -d --build report-viewer

all:
    just ghidra_bench && just stop && just dogbolt_bench

# --- Gestione ---

stop:
    docker compose stop

down:
    docker compose down --remove-orphans

save_ghidra_image:
    docker save -o ghidra_bench_image.tar ghidra-bench:latest

load_ghidra_image:
    docker load -i ghidra_bench_image.tar

kill_ghidra:
    bash ./kill_ghidra.sh

debug:
    sudo bash ./debug.sh

# ATTENZIONE: cancella TUTTE le immagini, i container e i volumi Docker della macchina
destroy:
    docker stop $(docker ps -aq) 2>/dev/null || true
    docker system prune -a --volumes -f
