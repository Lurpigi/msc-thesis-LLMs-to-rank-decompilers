"""Confronta un report di ghidra_bench riprodotto con quello originale.

Uso: python tools/compare_reports.py ORIGINALE.json RIPRODOTTO.json

Controlla, per ogni modello e binario presenti in entrambi:
  1. se il codice decompilato (base, PR) e' identico  -> Ghidra/PR riprodotti
  2. lo scarto relativo delle perplexity               -> server LLM riprodotto
  3. l'accordo sui vincitori dei 4 giudizi             -> variabilita' del giudice
"""
import json
import sys

JUDGES = ["llm_qualitative", "llm_qualitative_source", "llm_ast", "llm_ast_source"]
PPL = ["source_ppl", "base_ppl", "pr_ppl", "source_ast_ppl", "base_ast_ppl", "pr_ast_ppl"]


def index(report):
    out = {}
    for model, entries in report.get("results", {}).items():
        for e in entries:
            out[(model, e["binary"])] = e
    return out


def rel(a, b):
    if a in (None, 0) or b is None:
        return float("nan")
    return abs(a - b) / abs(a)


def main(orig_path, new_path):
    orig, new = index(json.load(open(orig_path))), index(json.load(open(new_path)))
    models_o = sorted({m for m, _ in orig})
    models_n = sorted({m for m, _ in new})
    print(f"Modelli originali: {models_o}  riprodotti: {models_n}")
    common = sorted(set(orig) & set(new))
    print(f"Voci originali: {len(orig)}  riprodotte: {len(new)}  in comune: {len(common)}")
    if not common:
        # Modelli diversi (es. profilo gpu12gb): si puo' comunque verificare
        # che Ghidra base e PR producano lo stesso codice decompilato.
        code_o = {b: (e["function_base"], e["function_pr"]) for (_, b), e in orig.items()}
        code_n = {b: (e["function_base"], e["function_pr"]) for (_, b), e in new.items()}
        bins = sorted(set(code_o) & set(code_n))
        same = [b for b in bins if code_o[b] == code_n[b]]
        print("Nessun modello in comune: confronto solo il codice decompilato.")
        for b in bins:
            print(f"  {b:<45} {'uguale' if b in same else 'DIVERSO'}")
        print(f"Codice decompilato identico: {len(same)}/{len(bins)}")
        print("Perplexity e giudizi non sono confrontabili con modelli diversi.")
        return 0 if bins else 1
    only_orig = sorted(set(orig) - set(new))
    if only_orig:
        print(f"Mancano nella riproduzione: {only_orig[:10]}")

    same_code = 0
    max_rel = {k: 0.0 for k in PPL}
    agree = {j: 0 for j in JUDGES}
    print()
    print(f"{'modello':<12} {'binario':<45} codice  dPPL max  giudizi (orig->nuovo)")
    for key in common:
        o, n = orig[key], new[key]
        code_ok = o["function_base"] == n["function_base"] and o["function_pr"] == n["function_pr"]
        same_code += code_ok
        rels = []
        for k in PPL:
            r = rel(o["metrics"].get(k), n["metrics"].get(k))
            rels.append(r)
            if r == r:  # not NaN
                max_rel[k] = max(max_rel[k], r)
        wins = []
        for j in JUDGES:
            wo, wn = o.get(j, {}).get("winner"), n.get(j, {}).get("winner")
            agree[j] += (wo == wn)
            wins.append(f"{wo}->{wn}")
        worst = max((r for r in rels if r == r), default=float("nan"))
        print(f"{key[0]:<12} {key[1]:<45} {'uguale' if code_ok else 'DIVERSO'}  {worst:7.2%}  {', '.join(wins)}")

    tot = len(common)
    print()
    print(f"Codice decompilato identico: {same_code}/{tot}")
    print("Scarto relativo massimo delle perplexity:")
    for k, v in max_rel.items():
        print(f"  {k:<15} {v:.2%}")
    print("Accordo sui vincitori:")
    for j, v in agree.items():
        print(f"  {j:<24} {v}/{tot} ({v / tot:.0%})")
    print()
    print("Lettura: codice diverso = Ghidra o la PR sono cambiati (version drift);")
    print("perplexity entro pochi % = server equivalente (la quantizzazione 4 bit non e' perfettamente deterministica);")
    print("i giudizi possono cambiare perche' la generazione usa temperature 0.4.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1], sys.argv[2]))
