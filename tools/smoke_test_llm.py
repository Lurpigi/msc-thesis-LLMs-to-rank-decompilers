"""Smoke test del server LLM (solo libreria standard).

Uso: python tools/smoke_test_llm.py [URL] [--no-generate]
     URL di default: http://localhost:8900

Per ogni modello esposto da /models prova /score, /loss e (se non disattivato) /generate,
stampando tempi e valori. Esce con codice 1 se qualcosa fallisce.
"""
import json
import sys
import time
import urllib.error
import urllib.request

CODE = "int sum(int *a, int n) {\n  int s = 0;\n  for (int i = 0; i < n; i++)\n    s += a[i];\n  return s;\n}\n"


def call(url, payload=None, timeout=1800):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    t = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = json.loads(r.read().decode())
    return body, time.perf_counter() - t


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    base = (args[0] if args else "http://localhost:8900").rstrip("/")
    do_gen = "--no-generate" not in sys.argv
    ok = True

    status, _ = call(f"{base}/")
    print(f"[/] {status}")
    models = call(f"{base}/models")[0]["available_models"]
    print(f"[/models] {models}")

    for m in models:
        print(f"\n=== {m} ===")
        try:
            r, t = call(f"{base}/score", {"model_id": m, "text": CODE})
            print(f"  /score    {t:6.1f}s  perplexity={r.get('perplexity'):.3f}  mean_logbits={r.get('mean_logbits'):.3f}")
            r, t = call(f"{base}/loss", {"model_id": m, "text": CODE})
            losses = r.get("losses", [])
            print(f"  /loss     {t:6.1f}s  token={len(losses)}  total_loss={sum(losses):.2f}")
            if do_gen:
                prompt = ('Which version is more readable? A: while(i<n){s+=a[i];i++;}  B: for(i=0;i<n;i++) s+=a[i]; '
                          'Answer ONLY with JSON {"motivation": "...", "winner": "A" | "B"}')
                r, t = call(f"{base}/generate", {"model_id": m, "prompt": prompt})
                text = r.get("response", "")
                print(f"  /generate {t:6.1f}s  risposta: {text[-200:]!r}")
                if '"winner"' not in text:
                    print("  [WARN] la risposta non contiene il campo winner: il parsing del benchmark fallirebbe")
        except urllib.error.HTTPError as e:
            ok = False
            detail = e.read().decode(errors="replace")[:500]
            print(f"  [ERRORE] {e}  dettaglio dal server: {detail}")
        except Exception as e:  # noqa: BLE001
            ok = False
            print(f"  [ERRORE] {e}")

    print("\nOK" if ok else "\nFALLITO")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
