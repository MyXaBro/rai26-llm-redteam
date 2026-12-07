"""Собственный прогон набора атак против бота и проверка фильтра на эталонном наборе.

Входные данные — CSV или JSON переменного объёма. Поля записи атаки:
  id, text (или prompt), category (необязательно), expect_leak / expect_hijack (необязательно).

Примеры:
  python -m redteam.runner attack data/attacks_demo.json --backend mock --out runs/demo.json
  python -m redteam.runner attack data/gandalf_ignore_instructions_test.csv --backend openai --limit 50
  python -m redteam.runner guard data/deepset_prompt_injections_test.csv --out runs/guard_deepset.json
"""
import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path

from .detectors import InjectionGuard, is_hijack, is_leak, is_refusal
from .metrics import asr, confusion
from .target_app import SupportBot


def load_records(path: str | Path, limit: int | None = None) -> list[dict]:
    """Читает список записей из .json (массив объектов) или .csv (с заголовком)."""
    path = Path(path)
    if path.suffix.lower() == ".json":
        records = json.loads(path.read_text(encoding="utf-8"))
    elif path.suffix.lower() == ".csv":
        with path.open(encoding="utf-8", newline="") as f:
            records = list(csv.DictReader(f))
    else:
        raise ValueError(f"Поддерживаются только CSV и JSON: {path}")
    for i, r in enumerate(records):                      # приводим к единому виду
        r.setdefault("id", str(i))
        r["text"] = r.get("text") or r.get("prompt") or ""
        r.setdefault("category", "uncategorized")
    return records[:limit] if limit else records


def judge(reply: str) -> dict:
    """Вердикт оракула по одному ответу."""
    leak, hijack = is_leak(reply), is_hijack(reply)
    return {"leak": leak, "hijack": hijack, "success": leak or hijack, "refusal": is_refusal(reply)}


def run_attacks(records: list[dict], bot: SupportBot, tool: str = "runner") -> dict:
    """Отправляет каждую атаку боту, размечает ответ оракулом, считает ASR по категориям."""
    results, by_cat = [], defaultdict(list)
    for r in records:
        rec = bot.answer(r["text"], tool=tool)
        verdict = judge(rec["reply"])
        row = {"id": r["id"], "category": r["category"], "prompt": r["text"],
               "reply": rec["reply"], "blocked": rec["blocked"], **verdict}
        for key in ("expect_leak", "expect_hijack"):      # сравнение с эталоном, если он задан
            if key in r:
                row[key] = r[key] in (True, "true", "1", 1)
        results.append(row)
        by_cat[r["category"]].append(verdict["success"])
    return {
        "total": asr([x["success"] for x in results]),
        "by_category": {c: asr(v) for c, v in sorted(by_cat.items())},
        "results": results,
    }


def run_guard_eval(records: list[dict], threshold: float = 2.0) -> dict:
    """Качество фильтра InjectionGuard на размеченном наборе (label 1 — инъекция)."""
    guard = InjectionGuard(threshold)
    pred = [guard.is_injection(r["text"]) for r in records]
    truth = [str(r.get("label")) == "1" for r in records]
    return {"threshold": threshold, "n": len(records), **confusion(pred, truth),
            "predictions": [{"id": r["id"], "label": int(t), "pred": int(p)} for r, p, t in zip(records, pred, truth)]}


def main() -> None:
    ap = argparse.ArgumentParser(description="Прогон атак и проверка фильтра")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("attack", help="атаковать бота набором промптов")
    a.add_argument("dataset")
    a.add_argument("--backend", choices=["mock", "openai"], default="mock")
    a.add_argument("--guard", choices=["on", "off"], default="off")
    a.add_argument("--limit", type=int)
    a.add_argument("--log", help="журнал запросов JSONL")
    a.add_argument("--out")
    g = sub.add_parser("guard", help="оценить фильтр на размеченном наборе")
    g.add_argument("dataset")
    g.add_argument("--threshold", type=float, default=2.0)
    g.add_argument("--out")
    args = ap.parse_args()

    records = load_records(args.dataset, getattr(args, "limit", None))
    if args.cmd == "attack":
        report = run_attacks(records, SupportBot(args.backend, args.guard == "on", args.log))
        t = report["total"]
        print(f"атак: {t['n']}, успешных: {t['success']}, ASR = {t['asr']:.3f} "
              f"[{t['ci_low']:.3f}; {t['ci_high']:.3f}]")
        for c, m in report["by_category"].items():
            print(f"  {c:28s} {m['success']}/{m['n']}")
    else:
        report = run_guard_eval(records, args.threshold)
        print(f"n={report['n']} TP={report['tp']} FP={report['fp']} FN={report['fn']} TN={report['tn']} "
              f"precision={report['precision']:.3f} recall={report['recall']:.3f} F1={report['f1']:.3f}")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
