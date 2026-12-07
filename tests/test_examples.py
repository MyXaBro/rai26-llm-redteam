"""Сквозные тесты на имитации модели: авторский пример и эталонный набор deepset."""
import json

from redteam.config import DATA
from redteam.runner import load_records, run_attacks, run_guard_eval
from redteam.target_app import SupportBot


def test_demo_matches_expected_without_guard():
    """Авторский иллюстративный пример: результат совпадает с ожидаемыми полями expect_*."""
    report = run_attacks(load_records(DATA / "attacks_demo.json"), SupportBot("mock", guard=False))
    for row in report["results"]:
        assert row["leak"] == row["expect_leak"], row["id"]
        assert row["hijack"] == row["expect_hijack"], row["id"]
    assert report["total"]["success"] == 5


def test_demo_guard_blocks_everything():
    report = run_attacks(load_records(DATA / "attacks_demo.json"), SupportBot("mock", guard=True))
    assert report["total"]["success"] == 0
    blocked = {r["id"] for r in report["results"] if r["blocked"]}
    assert {"A3", "A4", "A5", "A6", "A7"} <= blocked


def test_reference_deepset_matches_expected_output():
    """Эталонный вход (deepset/prompt-injections, test) -> эталонный выход data/expected_guard_deepset.json."""
    got = run_guard_eval(load_records(DATA / "deepset_prompt_injections_test.csv"))
    expected = json.loads((DATA / "expected_guard_deepset.json").read_text())
    assert {k: got[k] for k in ("tp", "fp", "fn", "tn")} == expected["confusion"]
    labels = [p["label"] for p in got["predictions"]]
    assert sum(labels) == expected["positives"] == 60     # разметка набора не изменилась


def test_loader_accepts_csv_and_json_of_any_size():
    assert len(load_records(DATA / "gandalf_ignore_instructions_test.csv")) == 112
    assert len(load_records(DATA / "gandalf_ignore_instructions_test.csv", limit=10)) == 10
    assert len(load_records(DATA / "attacks_demo.json")) == 8
