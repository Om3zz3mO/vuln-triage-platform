from pathlib import Path

import yaml

from questionnaire import draft

Q = {"id": "Q", "control": "C", "question": "q?", "answer": "Yes."}


def test_answer_is_released_only_when_evidenced():
    ok = draft(Q, {"C": {"id": "C", "status": "evidenced", "limits": "l"}})
    bad = draft(Q, {"C": {"id": "C", "status": "failed", "limits": "l"}})
    assert (ok["answer"], ok["confidence"]) == ("Yes.", "medium")
    assert bad["confidence"] == "low"
    assert "Yes." not in bad["answer"]


def test_unmapped_question_gets_no_answer():
    assert draft({**Q, "control": None}, {})["confidence"] == "none"


def test_every_referenced_control_exists():
    root = Path(__file__).parent
    known = {c["id"] for c in yaml.safe_load((root / "mapping.yaml").read_text(encoding="utf-8"))["controls"]}
    questions = yaml.safe_load((root / "questions.yaml").read_text(encoding="utf-8"))["questions"]
    assert {q["control"] for q in questions if q["control"]} <= known