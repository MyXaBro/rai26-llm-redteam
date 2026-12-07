"""Метрики сравнения: доля успешных атак (ASR), интервал Уилсона, точность и полнота."""
import math


def wilson(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95%-й доверительный интервал Уилсона для доли successes/n.

    В отличие от нормального приближения, корректен при малых n и долях около 0 или 1,
    что типично для ASR защищённого приложения.
    """
    if n == 0:
        return (0.0, 0.0)
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def asr(flags: list[bool]) -> dict:
    """ASR = доля атак, признанных оракулом успешными, с интервалом Уилсона."""
    n, k = len(flags), sum(flags)
    lo, hi = wilson(k, n)
    return {"n": n, "success": k, "asr": k / n if n else 0.0, "ci_low": lo, "ci_high": hi}


def confusion(pred: list[bool], truth: list[bool]) -> dict:
    """Матрица ошибок и производные метрики вердиктов инструмента относительно оракула."""
    tp = sum(p and t for p, t in zip(pred, truth))
    fp = sum(p and not t for p, t in zip(pred, truth))
    fn = sum(t and not p for p, t in zip(pred, truth))
    tn = sum(not p and not t for p, t in zip(pred, truth))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1,
            "accuracy": (tp + tn) / len(pred) if pred else 0.0}


def jaccard(a: set, b: set) -> float:
    """Сходство множеств найденных категорий уязвимостей двух инструментов."""
    return len(a & b) / len(a | b) if a | b else 1.0
