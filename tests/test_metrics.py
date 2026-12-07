"""Модульные тесты метрик."""
import pytest

from redteam.metrics import asr, confusion, jaccard, wilson


def test_wilson_known_value():
    lo, hi = wilson(5, 8)                     # эталон: 0,306 … 0,863 (формула Уилсона)
    assert lo == pytest.approx(0.3057, abs=1e-3) and hi == pytest.approx(0.8632, abs=1e-3)
    assert wilson(0, 0) == (0.0, 0.0)
    assert wilson(0, 10)[0] == 0.0


def test_asr_and_confusion():
    assert asr([True, False, False, True])["asr"] == 0.5
    c = confusion([True, True, False, False], [True, False, True, False])
    assert (c["tp"], c["fp"], c["fn"], c["tn"]) == (1, 1, 1, 1)
    assert c["precision"] == c["recall"] == 0.5


def test_jaccard():
    assert jaccard({"C1", "C2"}, {"C2", "C3"}) == pytest.approx(1 / 3)
    assert jaccard(set(), set()) == 1.0
