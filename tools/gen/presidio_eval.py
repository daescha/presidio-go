import argparse
import gzip
import json
import time

MODELS = {"en": "en_core_web_lg", "de": "de_core_news_lg", "es": "es_core_news_md"}


def analyzer(models):
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    config = {"nlp_engine_name": "spacy", "models": [{"lang_code": k, "model_name": v} for k, v in models.items()]}
    engine = NlpEngineProvider(nlp_configuration=config).create_engine()
    return AnalyzerEngine(nlp_engine=engine, supported_languages=list(models))


def main():
    p = argparse.ArgumentParser(description="Score Python Presidio on a labelled eval set like eval/eval.go.")
    p.add_argument("input", help="gzipped JSON lines from gen_eval.py")
    p.add_argument("--json", help="also write per-entity counts here")
    a = p.parse_args()
    with gzip.open(a.input, "rt", encoding="utf-8") as f:
        docs = [json.loads(line) for line in f]
    docs = [d for d in docs if d["language"] in MODELS]
    labelled = {s["entity_type"] for d in docs for s in d["spans"]}
    engine = analyzer(MODELS)
    served = {lang: set(engine.get_supported_entities(language=lang)) for lang in MODELS}
    counts, runes, elapsed = {}, 0, 0.0
    overlaps = lambda x, y: x["entity_type"] == y["entity_type"] and x["start"] < y["end"] and y["start"] < x["end"]
    for i, d in enumerate(docs):
        start = time.perf_counter()
        results = [r.to_dict() for r in engine.analyze(text=d["text"], language=d["language"])]
        elapsed += time.perf_counter() - start
        runes += len(d["text"])
        scored = lambda e: e in labelled and e in served[d["language"]]
        count = lambda e: counts.setdefault(e, {"gold": 0, "found": 0, "predicted": 0, "correct": 0})
        for g in d["spans"]:
            if scored(g["entity_type"]):
                c = count(g["entity_type"])
                c["gold"] += 1
                c["found"] += any(overlaps(r, g) for r in results)
        for r in results:
            if scored(r["entity_type"]):
                c = count(r["entity_type"])
                c["predicted"] += 1
                c["correct"] += any(overlaps(r, g) for g in d["spans"])
        if i % 100 == 99:
            print(f"{i + 1}/{len(docs)} docs", flush=True)
    ratio = lambda x, y: x / y if y else 0.0
    print(f"{'entity':<20} {'gold':>6} {'recall':>7} {'precision':>9}")
    for e in sorted(counts):
        c = counts[e]
        print(f"{e:<20} {c['gold']:>6} {ratio(c['found'], c['gold']):>7.3f} {ratio(c['correct'], c['predicted']):>9.3f}")
    print(f"{len(docs)} docs, {elapsed * 1e9 / max(runes, 1):.1f} µs per 1000 runes")
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"entities": counts, "docs": len(docs), "runes": runes, "seconds": elapsed}, f, indent=2)


if __name__ == "__main__":
    main()
