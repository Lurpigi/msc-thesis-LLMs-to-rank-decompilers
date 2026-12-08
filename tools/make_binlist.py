"""Estrae l'elenco dei binari valutati in un report di ghidra_bench.

Uso: python tools/make_binlist.py ghidra_bench/outputs/reports/8587.json > ghidra_bench/scripts/binlists/repro_8587.txt
Il file risultante si passa al benchmark con BINARIES_LIST=/app/scripts/binlists/<nome>.txt
"""
import json
import sys

report = json.load(open(sys.argv[1]))
bins = set()
for entries in report.get("results", {}).values():
    for e in entries:
        bins.add(e["binary"])
print(f"# binari dal report {sys.argv[1]} (PR {report.get('pr')})")
for b in sorted(bins):
    print(b)
