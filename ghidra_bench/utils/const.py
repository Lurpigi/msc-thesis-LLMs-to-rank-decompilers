import os
# CONFIGURATION
GHIDRA_REPO = "https://github.com/NationalSecurityAgency/ghidra"
GHIDRA_REPO_DIR = os.environ.get("GHIDRA_GIT_PATH")  # "/opt/ghidra_src"
GHIDRA_EXTRACTED_DIR = os.environ.get(
    "GHIDRA_EXTRACTED_PATH")  # "/opt/ghidra_exe"
BINARIES_DIR = os.path.abspath("Dataset/binary")
DATASET_PATH = os.path.abspath("Dataset/compiled_ds")
OUTPUT_DIR = os.path.abspath("outputs")
TARGET_FUNCTIONS = ["main", "test1", "test2", "test3", "test4"]
LLM_API_URL = os.environ.get("LLM_API_URL", "http://localhost:8900")
LLM_API_GEN = f"{LLM_API_URL}/generate"
LLM_API_SCORE = f"{LLM_API_URL}/score"
LLM_API_LOSS = f"{LLM_API_URL}/loss"
LLM_API_FREE = f"{LLM_API_URL}/free"
MAX_WORKERS = int(os.environ.get("GHIDRA_WORKERS", 4))
GRADLE_INSTALL_ROOT = "/opt/gradle"
MODELS_TO_BENCHMARK = []
MAX_SAMPLES = int(os.environ.get("MAX_SAMPLES") or 25)

# PR di Ghidra da valutare. GHIDRA_PRS="8587,8628" sceglie una lista,
# GHIDRA_PRS="auto" usa le PR aperte con label "Feature: Decompiler",
# vuoto = le cinque PR studiate nella tesi di Gigi.
DEFAULT_PRS = ['8628', '8587', '8161', '6722', '7253']
GHIDRA_PRS = os.environ.get("GHIDRA_PRS", "").strip()

# BINARIES_LIST: file di testo (un nome di binario per riga) per limitare
# la decompilazione a un sottoinsieme del dataset (utile per run rapide).
BINARIES_LIST = os.environ.get("BINARIES_LIST", "").strip()
