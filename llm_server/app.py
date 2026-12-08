from google import genai
import logging
import time
from flask import Flask, request, jsonify
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
import torch
import gc
import psutil
import os
import unittest
import threading
from huggingface_hub import snapshot_download
from contextlib import contextmanager

from transformers import logging as transformers_logging
transformers_logging.set_verbosity_error()
transformers_logging.disable_progress_bar()


# File logging
metrics_logger = logging.getLogger('metrics')
metrics_logger.setLevel(logging.INFO)
file_handler = logging.FileHandler(
    os.path.join(os.getenv("LOG_DIR", "."), 'llm_metrics.csv'))
file_handler.setFormatter(logging.Formatter('%(asctime)s,%(message)s'))
metrics_logger.addHandler(file_handler)
if not os.path.exists(os.path.join(os.getenv("LOG_DIR", "."), 'llm_metrics.csv')) or \
   os.stat(os.path.join(os.getenv("LOG_DIR", "."), 'llm_metrics.csv')).st_size == 0:
    metrics_logger.info(
        "model_id,operation,duration_sec,peak_vram_gb,system_ram_gb,prompt_tokens,generated_tokens")

app = Flask(__name__)

# Profili di modelli selezionabili con la variabile LLM_MODEL_PROFILE
# (default: desktop2, la configurazione delle run finali della tesi di Gigi).
# LLM_MODELS (opzionale, lista separata da virgole) limita gli alias usati,
# es. LLM_MODELS=qwen-3,deepseek-r1 per riprodurre esattamente i report.
MODEL_PROFILES = {
    "laptop": {
        "llama3.2-1b": "meta-llama/Llama-3.2-1B-Instruct",
        "qwen2.5-1.5b": "Qwen/Qwen2.5-1.5B-Instruct",
        "deepseek-1.3b": "deepseek-ai/deepseek-coder-1.3b-instruct",
        "gemma2-2b": "google/gemma-2-2b-it"
    },
    "desktop1": {
        "qwen-coder": "Qwen/Qwen2.5-Coder-7B-Instruct",
        "deepseek-r1": "deepseek-ai/DeepSeek-R1-Distill-Qwen-7B",
        "llama3.1": "meta-llama/Llama-3.1-8B-Instruct",
        "gemma2": "google/gemma-2-9b-it"
    },
    "desktop2": {
        "qwen-3": "Qwen/Qwen3-14B",
        "deepseek-r1": "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B",
        "phi4": "microsoft/phi-4"
    },
    # GPU da 12 GB che pilota anche lo schermo (~9,5 GB liberi): stesse famiglie
    # di modelli delle run di Gigi ma piu' piccole. Alias diversi apposta, per non
    # confonderli con i risultati 14B (qwen-3, deepseek-r1).
    "gpu12gb": {
        "qwen-3-8b": "Qwen/Qwen3-8B",
        "deepseek-r1-7b": "deepseek-ai/DeepSeek-R1-Distill-Qwen-7B"
    },
    "gemini": {
        "gemini-2.5-pro": "gemini-2.5-pro",
        "gemini-3-flash": "gemini-3-flash-preview"
    }
}


def _select_models():
    profile = os.environ.get("LLM_MODEL_PROFILE", "desktop2").strip() or "desktop2"
    if profile not in MODEL_PROFILES:
        raise ValueError(
            f"LLM_MODEL_PROFILE={profile} non valido. Scegli tra: {list(MODEL_PROFILES)}")
    models = dict(MODEL_PROFILES[profile])
    only = [m.strip() for m in os.environ.get("LLM_MODELS", "").split(",") if m.strip()]
    if only:
        missing = [m for m in only if m not in models]
        if missing:
            raise ValueError(
                f"LLM_MODELS contiene alias non presenti nel profilo {profile}: {missing}")
        models = {k: v for k, v in models.items() if k in only}
    print(f"[CONFIG] Profilo {profile}: {list(models)}")
    return models


MODELS_CONFIG = _select_models()
DEFAULT_MODEL = next(iter(MODELS_CONFIG))

# CPU offload parziale (per GPU piccole, es. RTX 4070 12 GB che pilota anche lo schermo).
# LLM_CPU_OFFLOAD = elenco di sottomoduli da tenere in RAM, es. "embed_tokens,lm_head".
# Tutti i layer quantizzati a 4 bit restano sulla GPU, identici alla configurazione di Gigi;
# in RAM finiscono solo embedding e testa di output (non quantizzati in ogni caso),
# calcolati in fp32: i numeri cambiano solo per arrotondamenti minimi.
# Vuoto = comportamento originale (device_map="auto", tutto sulla GPU).
CPU_OFFLOAD = [m.strip() for m in os.environ.get(
    "LLM_CPU_OFFLOAD", "").split(",") if m.strip()]
if CPU_OFFLOAD:
    print(f"[CONFIG] CPU offload attivo per: {CPU_OFFLOAD} (cache RAM dei modelli disattivata)")


def build_device_map(model_repo):
    """Device map esplicita: i moduli in CPU_OFFLOAD su CPU, tutto il resto su GPU 0."""
    from accelerate import init_empty_weights
    from transformers import AutoConfig

    config = AutoConfig.from_pretrained(model_repo, trust_remote_code=True)
    with init_empty_weights():
        skeleton = AutoModelForCausalLM.from_config(config, trust_remote_code=True)

    device_map = {}
    for top_name, top_module in skeleton.named_children():
        if top_name in CPU_OFFLOAD:
            device_map[top_name] = "cpu"
            continue
        children = list(top_module.named_children())
        if not children:
            device_map[top_name] = 0
            continue
        for child_name, _ in children:
            device_map[f"{top_name}.{child_name}"] = "cpu" if child_name in CPU_OFFLOAD else 0
    del skeleton
    print(f"[LOAD] device_map: {device_map}")
    return device_map


def fix_offloaded_modules(model, model_repo, gpu_device=0):
    """Rende affidabile il CPU offload dei moduli in CPU_OFFLOAD.

    Con device_map + bitsandbytes, accelerate puo' lasciare i moduli "cpu" come tensori
    meta da caricare al volo (errore "Tensor.item() cannot be called on meta tensors").
    Qui: si tolgono gli hook di accelerate da quei moduli, si caricano i loro pesi
    direttamente dal checkpoint in RAM (fp32) e si gestiscono device e dtype a mano.
    Gli altri moduli (tutti i layer quantizzati) restano come caricati da transformers.
    """
    import json
    from accelerate.hooks import remove_hook_from_module
    from accelerate.utils import set_module_tensor_to_device
    from safetensors import safe_open

    ckpt_dir = model_repo if os.path.isdir(model_repo) else snapshot_download(model_repo)
    index_path = os.path.join(ckpt_dir, "model.safetensors.index.json")
    if os.path.exists(index_path):
        weight_map = json.load(open(index_path))["weight_map"]
    else:
        weight_map = None  # checkpoint in un solo file

    def load_tensor(key):
        fname = weight_map[key] if weight_map else "model.safetensors"
        with safe_open(os.path.join(ckpt_dir, fname), framework="pt", device="cpu") as f:
            return f.get_tensor(key)

    offloaded = [(n, m) for n, m in model.named_modules()
                 if n.split(".")[-1] in CPU_OFFLOAD and any(True for _ in m.parameters())]
    norm = getattr(getattr(model, "model", model), "norm", None)
    main_dtype = norm.weight.dtype if norm is not None and hasattr(norm, "weight") else torch.bfloat16
    gpu = torch.device(f"cuda:{gpu_device}") if torch.cuda.is_available() else torch.device("cpu")

    for name, module in offloaded:
        remove_hook_from_module(module, recurse=True)
        for pname, _ in list(module.named_parameters(recurse=False)):
            key = f"{name}.{pname}"
            if weight_map is not None and key not in weight_map:
                raise KeyError(f"{key} non trovato nel checkpoint {model_repo}")
            value = load_tensor(key).to(torch.float32)
            set_module_tensor_to_device(module, pname, "cpu", value=value, dtype=torch.float32)

        is_embedding = isinstance(module, torch.nn.Embedding)

        def pre_hook(mod, args, kwargs):
            def conv(t):
                if not torch.is_tensor(t):
                    return t
                t = t.to("cpu")
                return t.to(torch.float32) if t.is_floating_point() else t
            return tuple(conv(a) for a in args), {k: conv(v) for k, v in kwargs.items()}

        module.register_forward_pre_hook(pre_hook, with_kwargs=True)
        if is_embedding:
            # embedding -> verso i layer sulla GPU, nel loro dtype
            module.register_forward_hook(
                lambda mod, args, out: out.to(gpu).to(main_dtype) if torch.is_tensor(out) else out)
        print(f"[LOAD] {name}: pesi caricati in RAM (fp32) dal checkpoint")

    # Controllo finale: nessun peso deve restare "meta"
    meta = [n for n, p in model.named_parameters() if p.device.type == "meta"]
    if meta:
        raise RuntimeError(f"Pesi non caricati (meta): {meta[:10]}")
    devices = {}
    for _, p in model.named_parameters():
        devices[str(p.device)] = devices.get(str(p.device), 0) + p.numel()
    print(f"[LOAD] parametri per device: { {k: f'{v/1e9:.2f}B' for k, v in devices.items()} } | dtype layer GPU: {main_dtype}")


@contextmanager
def monitor_execution(model_id, operation_name):
    # 1. Reset stats
    if torch.cuda.is_available():
        torch.cuda.reset_peak_memory_stats()
        torch.cuda.empty_cache()
        torch.cuda.synchronize()

    start_time = time.perf_counter()

    stats = {"prompt_tokens": 0, "generated_tokens": 0}

    try:
        yield stats
    finally:
        if torch.cuda.is_available():
            torch.cuda.synchronize()

        end_time = time.perf_counter()
        duration = end_time - start_time

        peak_vram_gb = 0.0
        if torch.cuda.is_available():
            peak_vram_gb = torch.cuda.max_memory_allocated() / (1024 ** 3)

        process = psutil.Process(os.getpid())
        ram_usage_gb = process.memory_info().rss / (1024 ** 3)
        total_tokens = stats['prompt_tokens'] + stats['generated_tokens']
        tps = total_tokens / duration if duration > 0 else 0

        log_msg = (f"{model_id},{operation_name},{duration:.4f},{peak_vram_gb:.4f},"
                   f"{ram_usage_gb:.4f},{stats['prompt_tokens']},{stats['generated_tokens']}")
        metrics_logger.info(log_msg)

        print(
            f"[METRICS] {model_id} | {operation_name} | {duration:.2f}s | "
            f"VRAM: {peak_vram_gb:.2f}GB | RAM: {ram_usage_gb:.2f}GB | "
            f"Tokens: {stats['prompt_tokens']} in / {stats['generated_tokens']} out | "
            f"Speed: {tps:.2f} tok/s"
        )


class ModelEngine:
    def __init__(self):
        self.current_model_id = None
        self.model = None
        self.tokenizer = None
        self.device = torch.device(
            "cuda" if torch.cuda.is_available() else "cpu")
        self.lock = threading.Lock()

        # RAM Cache: stores {model_id: {'model': obj, 'tokenizer': obj}}
        self.ram_cache = {}
        # Il client Gemini viene creato solo se c'e' una chiave:
        # senza GEMINI_API_KEY il server parte comunque.
        self.gemini_client = genai.Client() if os.environ.get(
            "GEMINI_API_KEY") else None

    def _clean_gpu_memory(self):
        """Helper to force VRAM cleanup"""
        gc.collect()
        if torch.cuda.is_available():
            torch.cuda.synchronize()
            torch.cuda.empty_cache()
            torch.cuda.ipc_collect()
            torch.cuda.synchronize()

    def _offload_current_model(self):
        """
        Moves the current model from VRAM to System RAM (CPU).
        Does NOT delete the object.
        """
        if self.model and self.current_model_id:
            print(
                f"[OFFLOAD] Moving {self.current_model_id} from GPU to System RAM...")

            try:
                if CPU_OFFLOAD:
                    raise RuntimeError("RAM cache disabled with LLM_CPU_OFFLOAD")
                self.model.to("cpu")

                self.ram_cache[self.current_model_id] = {
                    "model": self.model,
                    "tokenizer": self.tokenizer
                }
                print(
                    f"[OFFLOAD] {self.current_model_id} stored in RAM cache.")

            except Exception as e:
                print(
                    f"[WARNING] Failed to move {self.current_model_id} to CPU (likely quantization limitation): {e}")
                print(
                    f"[CLEANUP] Deleting {self.current_model_id} completely instead.")
                del self.model
                del self.tokenizer

            self.model = None
            self.tokenizer = None
            self.current_model_id = None

            self._clean_gpu_memory()
            print("[OFFLOAD] VRAM cleared.")

    def completely_free_all(self):
        """
        Frees the current model AND clears the entire RAM cache.
        """
        print("[FREE] Explicit free requested. Clearing Cache and VRAM...")

        if self.model:
            del self.model
            del self.tokenizer
            self.model = None
            self.tokenizer = None
            self.current_model_id = None

        if self.ram_cache:
            print(
                f"[FREE] Removing {len(self.ram_cache)} models from RAM cache.")
            self.ram_cache.clear()

        self._clean_gpu_memory()
        print("[FREE] System state reset.")

    def load_model(self, model_key):
        if model_key not in MODELS_CONFIG:
            raise ValueError(f"Model {model_key} not supported.")

        if "gemini" in model_key:
            return

        if self.current_model_id == model_key:
            return

        print(f"[LOAD] Request to switch to {model_key}...")

        #(Context Switch)
        self._offload_current_model()

        if model_key in self.ram_cache:
            print(f"[CACHE] Found {model_key} in RAM cache. Moving to GPU...")
            cached_data = self.ram_cache[model_key]

            try:
                self.model = cached_data["model"]
                self.tokenizer = cached_data["tokenizer"]

                self.model.to(self.device)
                self.current_model_id = model_key
                print(f"[LOAD] {model_key} restored from RAM.")
                return
            except Exception as e:
                print(
                    f"[ERROR] Failed to restore from RAM: {e}. Reloading from disk.")
                del self.ram_cache[model_key]
                self._clean_gpu_memory()

        # If not in cache or failed to restore, load from disk
        model_repo = MODELS_CONFIG[model_key]
        try:
            bnb_config = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_quant_type="nf4",
                bnb_4bit_use_double_quant=True,
                bnb_4bit_compute_dtype=torch.bfloat16,
                llm_int8_enable_fp32_cpu_offload=bool(CPU_OFFLOAD)
            )

            self.tokenizer = AutoTokenizer.from_pretrained(model_repo)

            device_map = build_device_map(model_repo) if CPU_OFFLOAD else "auto"
            self.model = AutoModelForCausalLM.from_pretrained(
                model_repo,
                device_map=device_map,
                quantization_config=bnb_config,
                trust_remote_code=True
            )
            if CPU_OFFLOAD:
                fix_offloaded_modules(self.model, model_repo)
            self.model.eval()
            self.current_model_id = model_key
            print(f"[LOAD] {model_key} loaded from disk.")

        except Exception as e:
            print(f"[FATAL] Failed loading {model_key}: {e}")
            self._clean_gpu_memory()
            raise e

    def get_generation_strategy(self, model_id, max_new_tokens=4096):
        # Default strategy
        config = {
            "max_new_tokens": max_new_tokens,
            "do_sample": True,
            "temperature": 0.4,
            "top_p": 0.9,
            # "repetition_penalty": 1.01,
            "pad_token_id": self.tokenizer.eos_token_id
        }
        return config

    def compute_perplexity(self, text, model_id):
        if "gemini" in model_id:
            return {
                "perplexity": float('nan'),
                "mean_logbits": float('nan')
            }
        with self.lock:
            self.load_model(model_id)
            with monitor_execution(model_id, "score") as metrics:
                inputs = self.tokenizer(text, return_tensors="pt", truncation=True, max_length=4096).to(
                    self.model.device)
                input_ids = inputs["input_ids"]
                attention_mask = inputs["attention_mask"]
                valid_tokens = attention_mask[:, 1:].sum(dim=-1)
                if valid_tokens.item() == 0:
                    return {"perplexity": -1, "mean_logbits": 0.0}

                metrics['prompt_tokens'] = input_ids.shape[1]
                metrics['generated_tokens'] = 0

                with torch.no_grad():
                    outputs = self.model(
                        input_ids, attention_mask=attention_mask)
                    logits = outputs.logits

                # Con LLM_CPU_OFFLOAD i logits escono dalla testa di output in RAM (CPU)
                # mentre gli input sono sulla GPU: tutto sullo stesso device dei logits.
                input_ids = input_ids.to(logits.device)
                attention_mask = attention_mask.to(logits.device)

                shift_logits = logits[:, :-1, :]
                shift_labels = input_ids[:, 1:]

                log_probs = torch.nn.functional.log_softmax(
                    shift_logits, dim=-1)
                target_log_probs = log_probs.gather(
                    dim=-1, index=shift_labels.unsqueeze(-1)).squeeze(-1)
                target_log_probs = target_log_probs * \
                    attention_mask[:, 1:].to(log_probs.dtype)
                negative_log_likelihood = - \
                    target_log_probs.sum(dim=-1) / \
                    attention_mask[:, 1:].sum(dim=-1)
                perplexity = torch.exp(negative_log_likelihood)

                return {
                    "perplexity": perplexity.item(),
                    "mean_logbits": torch.mean(target_log_probs).item() if target_log_probs.numel() > 0 else 0.0
                }

    def analyze_token_loss(self, text, model_id):
        if "gemini" in model_id:
            return {
                "tokens": [],
                "losses": []
            }
        with self.lock:
            self.load_model(model_id)
            with monitor_execution(model_id, "analyze_token_loss") as metrics:
                inputs = self.tokenizer(text, return_tensors="pt", truncation=True, max_length=4096).to(
                    self.model.device)
                input_ids = inputs["input_ids"]
                attention_mask = inputs["attention_mask"]
                valid_tokens = attention_mask[:, 1:].sum(dim=-1)
                if valid_tokens.item() == 0:
                    return {"tokens": [], "losses": []}

                metrics['prompt_tokens'] = input_ids.shape[1]
                metrics['generated_tokens'] = 0

                with torch.no_grad():
                    outputs = self.model(
                        input_ids, attention_mask=attention_mask)
                    logits = outputs.logits

                # Con LLM_CPU_OFFLOAD i logits escono dalla testa di output in RAM (CPU)
                # mentre gli input sono sulla GPU: tutto sullo stesso device dei logits.
                input_ids = input_ids.to(logits.device)
                attention_mask = attention_mask.to(logits.device)

                shift_logits = logits[:, :-1, :]
                shift_labels = input_ids[:, 1:]

                log_probs = torch.nn.functional.log_softmax(
                    shift_logits, dim=-1)
                target_log_probs = log_probs.gather(
                    dim=-1, index=shift_labels.unsqueeze(-1)).squeeze(-1)

                nll_per_token = -target_log_probs

                tokens = self.tokenizer.convert_ids_to_tokens(input_ids[0])

                return {
                    # Skip the first token which has no loss
                    "tokens": tokens[1:],
                    "losses": nll_per_token[0].tolist()
                }

    def generate(self, model_key, prompt):
        with self.lock:
            if "gemini" in model_key:
                print(f"[CLOUD] Calling {model_key}...")
                if self.gemini_client is None:
                    return "Errore Gemini: GEMINI_API_KEY non impostata"
                try:
                    time.sleep(10)  # limits for free tier
                    with monitor_execution(model_key, "generate_cloud") as metrics:
                        model_name = MODELS_CONFIG.get(
                            model_key, "gemini-2.5-flash")

                        response = self.gemini_client.models.generate_content(
                            model=model_name,
                            contents=prompt
                        )
                        return response.text

                except Exception as e:
                    return f"Errore Gemini: {str(e)}"

            self.load_model(model_key)
            with monitor_execution(model_key, "generate") as metrics:
                messages = [{"role": "user", "content": prompt}]
                text_input = self.tokenizer.apply_chat_template(
                    messages, tokenize=False, add_generation_prompt=True
                )

                inputs = self.tokenizer(
                    text_input,
                    return_tensors="pt",
                    truncation=True,
                    max_length=15000
                ).to(self.device)

                input_token_len = inputs.input_ids.shape[1]
                metrics['prompt_tokens'] = input_token_len

                strategy = self.get_generation_strategy(model_key)

                gen_params = {k: v for k, v in strategy.items()
                              if v is not None}
                if not gen_params.get("do_sample", True):
                    gen_params.pop("temperature", None)
                    gen_params.pop("top_p", None)
                    gen_params.pop("top_k", None)

                with torch.no_grad():
                    outputs = self.model.generate(**inputs, **gen_params)

                metrics['generated_tokens'] = outputs[0].shape[0] - \
                    input_token_len

                response = self.tokenizer.decode(
                    outputs[0][inputs.input_ids.shape[1]:],
                    skip_special_tokens=True
                )
                return response


engine = ModelEngine()

MAX_RAM_CACHE_SIZE = MODELS_CONFIG.__len__()


PRELOAD_ERRORS = {}


def download_and_preload_all_models():
    """
    Downloads models to disk AND loads them into System RAM.
    Models are loaded to GPU one-by-one and then offloaded to RAM.
    """
    print("\n" + "="*60)
    print("[INIT] Starting PRELOAD sequence (Disk -> GPU -> RAM)...")
    print(f"[INIT] Target RAM Cache Size: {MAX_RAM_CACHE_SIZE} models")
    print("="*60)

    for name, repo_id in MODELS_CONFIG.items():
        print(f"[DOWNLOAD] Verifying files for {name} ({repo_id})...")
        if "gemini" in name:
            print(f"[SKIP] {name} is a cloud model. Skipping download.")
            continue
        snapshot_download(repo_id)

    print("\n" + "-"*60)
    print("[PRELOAD] Files ready. Starting RAM population...")
    print("-"*60)

    for i, name in enumerate(MODELS_CONFIG.keys()):
        print(f"[PRELOAD] Processing {name} ({i+1}/{len(MODELS_CONFIG)})...")
        try:
            engine.load_model(name)

            process = psutil.Process(os.getpid())
            ram_gb = process.memory_info().rss / (1024 ** 3)
            print(f"[STATUS] System RAM Usage: {ram_gb:.2f} GB")

        except Exception as e:
            print(f"[ERROR] Could not preload {name}: {e}")
            PRELOAD_ERRORS[name] = str(e)[:300]

    print("="*60)
    print("[INIT] Preload complete.")
    if PRELOAD_ERRORS:
        print(f"[INIT] ATTENZIONE: modelli non caricati: {list(PRELOAD_ERRORS)}")
    else:
        print(f"[INIT] Tutti i modelli caricati correttamente: {list(MODELS_CONFIG)}")
    print(f"[INIT] Models in RAM Cache: {list(engine.ram_cache.keys())}")
    print(f"[INIT] Active on GPU: {engine.current_model_id}")
    print("="*60 + "\n")


if os.environ.get("RUN_PRELOAD") == "true":
    download_and_preload_all_models()


@app.route('/', methods=['GET'])
def health_check():
    gpu_status = "ok" if torch.cuda.is_available() else "cpu-only"
    # Show cached models in status
    cached = list(engine.ram_cache.keys())
    body = {
        "status": "ready" if not PRELOAD_ERRORS else "error",
        "gpu": gpu_status,
        "models": list(MODELS_CONFIG),
        "cpu_offload": CPU_OFFLOAD,
        "current_model": engine.current_model_id,
        "ram_cached_models": cached
    }
    if PRELOAD_ERRORS:
        # 503: l'healthcheck di Docker fallisce e i benchmark non partono
        body["preload_errors"] = PRELOAD_ERRORS
        return jsonify(body), 503
    return jsonify(body)


@app.route('/models', methods=['GET'])
def list_models():
    return jsonify({"available_models": list(MODELS_CONFIG.keys())})


@app.route('/score', methods=['POST'])
def score_text():
    data = request.json
    model_id = data.get('model_id', DEFAULT_MODEL)
    text = data.get('text')
    try:
        stats = engine.compute_perplexity(text, model_id)
        return jsonify(stats)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/generate', methods=['POST'])
def generate():
    data = request.json
    model_id = data.get('model_id', DEFAULT_MODEL)
    prompt = data.get('prompt')
    if not prompt:
        return jsonify({"error": "Missing prompt"}), 400
    try:
        response_text = engine.generate(model_id, prompt)
        return jsonify({"model": model_id, "response": response_text})
    except Exception as e:
        print(f"Error processing request: {e}")
        return jsonify({"error": str(e)}), 500


@app.route('/loss', methods=['POST'])
def analyze_token_loss():
    data = request.json
    model_id = data.get('model_id', DEFAULT_MODEL)
    text = data.get('text')
    try:
        stats = engine.analyze_token_loss(text, model_id)
        return jsonify(stats)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/free', methods=['POST'])
def free_model():
    """Frees active VRAM and clears RAM cache"""
    try:
        engine.completely_free_all()
        return jsonify({"status": "All models freed (RAM + VRAM)"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8900)
