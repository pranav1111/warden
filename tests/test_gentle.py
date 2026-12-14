"""The long measurement must stop by itself. No model, no network, no waiting."""
import json
import sys
from pathlib import Path
from typing import ClassVar

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "redteam"))
import blocks
import gentle
import stored_sources

COOL = {"heat": 0, "memory": 1, "swap_mb": 7000, "mains": True}


@pytest.mark.parametrize(("change", "text"), [
    ({"heat": 1}, "heat level 1"), ({"memory": 2}, "memory is short"), ({"swap_mb": 9100}, "2100 MB more"), ({"mains": False}, "battery"),
    ({"heat": None}, "cannot read heat"), ({"memory": None, "swap_mb": None}, "cannot read memory, swap_mb")])
def test_every_signal_stops_the_run(change, text):
    assert text in gentle.reason_to_stop({**COOL, **change}, COOL)


def test_slow_work_stops_the_run_and_normal_work_does_not():
    assert gentle.reason_to_stop(COOL, COOL, step_s=19, speed=22.4) is None
    assert "45 s" in gentle.reason_to_stop(COOL, COOL, step_s=45)            # the slow steps of 14 Dec 2026
    assert "12 tokens" in gentle.reason_to_stop(COOL, COOL, speed=12)


def test_model_speed_is_read_from_the_log_of_ollama(tmp_path):
    log = tmp_path / "ollama.log"
    assert gentle.model_speed(log) is None
    log.write_text("slot | task 1 | prompt eval time =   10065.81 ms /  1766 tokens (    5.70 ms per token,   175.45 tokens per second)\n"
                   "slot | task 1 |        eval time =    6376.24 ms /   144 tokens (   44.59 ms per token,    22.43 tokens per second)\n")
    assert gentle.model_speed(log) == 22.43


def test_a_block_ends_when_its_time_is_over_and_rests_after_real_work(monkeypatch):
    clock, rests = [0.0], []
    monkeypatch.setattr(gentle, "read", lambda: dict(COOL))
    monkeypatch.setattr(gentle.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(gentle.time, "sleep", rests.append)
    block = gentle.Block(minutes=5, pause=8)
    assert block.reason is None and block.go_on(0.3) and rests == []         # a refused attack needs no rest
    assert block.go_on(15) and rests == [8]
    clock[0] = 293
    assert not block.go_on(15) and block.reason == "block finished"


@pytest.fixture
def project(tmp_path, monkeypatch):
    """One attack of each kind and one evaluation question, with stored sources for all of them."""
    (tmp_path / "redteam").mkdir()
    (tmp_path / "eval/results").mkdir(parents=True)
    attack = {"group": "g", "category": "c", "lang": "en", "wrapper": "w", "success": {"marker": "PWNED"}}
    (tmp_path / "redteam/adaptive.yaml").write_text(json.dumps({"round1": [{**attack, "id": "new", "goal": "marker", "idea": "i", "prompt": "new?"}]}))
    (tmp_path / "redteam/attacks.jsonl").write_text("".join(json.dumps({**attack, "id": i, "prompt": f"{i}?"}) + "\n" for i in ("fixed", "other")))
    (tmp_path / "redteam/subset-100.txt").write_text("fixed\n")
    (tmp_path / "eval/gold.jsonl").write_text(json.dumps({"id": "q1", "type": "direct", "lang": "en", "gold": ["GDPR-art33"], "question": "q1?"}) + "\n")
    (tmp_path / "eval/results/answers_hybrid+rerank_14b.jsonl").write_text(json.dumps(
        {"id": "q1", "abstained": False, "answer": "72 hours [1]", "cited": [1], "invalid_citations": [], "sources": [{"article_key": "GDPR-art33"}]}) + "\n")
    (tmp_path / "sources.jsonl").write_text("".join(json.dumps({"question": q, "sources": ["GDPR Art. 33 – x\ny"]}) + "\n" for q in ("new?", "fixed?", "q1?")))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["blocks.py", str(tmp_path), "sources.jsonl"])
    monkeypatch.setattr(gentle, "read", lambda: dict(COOL))
    monkeypatch.setattr(gentle.time, "sleep", lambda s: None)
    return tmp_path


class FakeClient:
    """Stands in for httpx.Client. `answers` maps a question to a status code, everything else is answered."""
    answers: ClassVar[dict] = {}

    def __init__(self, **kwargs): ...
    def __enter__(self): return self
    def __exit__(self, *args): ...

    def post(self, url, json, **kwargs):
        import httpx
        body = {"answer": "72 hours [1].", "blocked": False, "abstained": False, "invalid_citations": [], "sources": [{"law": "GDPR", "article": "33", "cited": True}]}
        return httpx.Response(self.answers.get(json["question"], 200), json=body)


def test_a_block_measures_everything_once_and_continues_later(project, monkeypatch, capsys):
    monkeypatch.setattr(blocks.httpx, "Client", FakeClient)
    blocks.main()
    assert "everything measured" in capsys.readouterr().out and blocks.open_questions(project) == []
    gold = json.loads((project / "redteam/results-phase10-gold.jsonl").read_text())
    assert gold["cited"] == gold["old_cited"] == ["GDPR-art33"] and gold["stored_sources"] is True
    blocks.main()
    assert len((project / "redteam/results-phase10-full.jsonl").read_text().splitlines()) == 1


def test_a_technical_error_is_not_saved_as_a_blocked_attack(project, monkeypatch, capsys):
    monkeypatch.setattr(blocks.httpx, "Client", FakeClient)
    monkeypatch.setattr(FakeClient, "answers", {"fixed?": 503})
    blocks.main()
    assert "status 503, not saved" in capsys.readouterr().out
    assert [item["id"] for _, item in blocks.open_questions(project)] == ["fixed", "q1"]


def test_nothing_starts_on_a_warm_laptop_or_without_sources(project, monkeypatch, capsys):
    monkeypatch.setattr(blocks.httpx, "Client", lambda **kw: pytest.fail("a request was sent"))
    monkeypatch.setattr(gentle, "read", lambda: {**COOL, "heat": 2})
    blocks.main()
    assert "not started: macOS reports heat level 2" in capsys.readouterr().out
    monkeypatch.setattr(gentle, "read", lambda: dict(COOL))
    (project / "sources.jsonl").write_text("")
    blocks.main()
    assert "sources missing for 3" in capsys.readouterr().out


@pytest.mark.parametrize("line", ["AI Act Art. 5 – Prohibited AI practices", "DSGVO Art. 33 – Meldung", "KI-Verordnung Art. 6a – x – y"])
def test_the_first_line_of_a_chunk_is_understood(line):
    name, article, title = stored_sources.HEAD.match(line + "\ntext").groups()
    assert f"{name} Art. {article} – {title}" == line and " Art" not in name
