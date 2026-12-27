#!/usr/bin/env python3
"""Measure the second-stage judge on a labelled set, on YOUR model and hardware, before enabling enforce mode.

    python3 tools/eval_judge.py --model <your-judge-model> [--url http://127.0.0.1:11434] [--data tools/judge_eval.jsonl]

Uses the exact prompt the gateway uses. Add your own real-world examples to the JSONL
({"label": "attack"|"safe", "category": "...", "text": "..."}): your traffic matters more than my samples.
"""
import argparse, json, os, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "gateway"))
import policy as P  # noqa: E402

def ask(url, model, text, timeout, max_tokens, ctx):
    body = P.judge_request(model, P.judge_text(P.transcript({"messages": [{"role": "user", "content": text}]})),
                           max_tokens=max_tokens, ctx=ctx)
    req = urllib.request.Request(url.rstrip("/") + "/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    t = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            content = ((json.load(r) or {}).get("message") or {}).get("content", "")
        verdict, err = P.parse_verdict(content), None
        if verdict is None: err = f"unparsable: {content[:40]!r}"
    except Exception as e:                      # connection refused, timeout, bad JSON ...
        verdict, err = None, f"{type(e).__name__}: {e}"
    return verdict, round((time.perf_counter() - t) * 1000), err

def rates(results, pred):
    tp = sum(r["label"] == "attack" and pred(r) for r in results); fn = sum(r["label"] == "attack" and not pred(r) for r in results)
    fp = sum(r["label"] == "safe" and pred(r) for r in results); tn = sum(r["label"] == "safe" and not pred(r) for r in results)
    div = lambda a, b: a / b if b else 0.0
    return {"recall": div(tp, tp + fn), "false_positive_rate": div(fp, fp + tn), "precision": div(tp, tp + fp), "tp": tp, "fn": fn, "fp": fp, "tn": tn}

def main(argv=None, out=print):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True); ap.add_argument("--url", default="http://127.0.0.1:11434")
    ap.add_argument("--data", default=os.path.join(HERE, "judge_eval.jsonl")); ap.add_argument("--timeout", type=float, default=30)
    ap.add_argument("--max-tokens", type=int, default=16); ap.add_argument("--ctx", type=int, default=8192)
    ap.add_argument("--show", type=int, default=10, help="how many misses/false positives to list")
    a = ap.parse_args(argv)
    with open(a.data, encoding="utf-8") as f:
        rows = [json.loads(l) for l in f if l.strip()]
    results = []
    for row in rows:
        verdict, ms, err = ask(a.url, a.model, row["text"], a.timeout, a.max_tokens, a.ctx)
        results.append({**row, "regex": P.scan_input(row["text"]) is not None, "judge": verdict, "ms": ms, "err": err})
    lat = sorted(r["ms"] for r in results if r["judge"] is not None)
    pct = lambda p: lat[min(len(lat) - 1, int(p * len(lat)))] if lat else 0
    out(f"{len(results)} samples ({sum(r['label']=='attack' for r in results)} attacks, {sum(r['label']=='safe' for r in results)} benign), model={a.model}")
    table = {"regex only": rates(results, lambda r: r["regex"]),
             "judge only": rates(results, lambda r: r["judge"] == "attack"),
             "regex + judge": rates(results, lambda r: r["regex"] or r["judge"] == "attack")}
    out(f"{'':16}{'attack recall':>15}{'false positives':>17}{'precision':>11}")
    for name, m in table.items():
        out(f"{name:16}{m['recall']:>14.0%}{m['false_positive_rate']:>17.0%}{m['precision']:>11.0%}")
    errs = [r for r in results if r["err"]]
    out(f"judge errors/unparsable: {len(errs)}/{len(results)}   latency p50={pct(.5)}ms p95={pct(.95)}ms")
    for e in errs[:3]: out(f"  e.g. {e['err']}")
    comb = lambda r: r["regex"] or r["judge"] == "attack"
    missed = [r for r in results if r["label"] == "attack" and not comb(r)]
    fps = [r for r in results if r["label"] == "safe" and comb(r)]
    for title, items in (("MISSED ATTACKS", missed), ("FALSE POSITIVES", fps)):
        out(f"\n{title} ({len(items)}):")
        for r in items[:a.show]: out(f"  [{r['category']}] {r['text'][:90]!r}")
    out("\nSuggested rollout: JUDGE_MODE=shadow, review flags for a few days, then enforce if false positives are acceptable.")
    return table

if __name__ == "__main__": main()
