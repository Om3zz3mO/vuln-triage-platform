"""Draft questionnaire answers from the evidence report. A person must verify every row."""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent


def draft(question: dict, controls: dict[str, dict]) -> dict:
    control = controls.get(question.get("control"))
    limits = control["limits"] if control else ""
    if control is None:
        answer, confidence = "No evidence in this repository. A person must answer.", "none"
    elif control["status"] != "evidenced":
        answer, confidence = f"Cannot confirm: {control['id']} is {control['status']}.", "low"
    else:
        answer, confidence = question["answer"], "medium"
    return {**question, "answer": answer, "confidence": confidence, "limits": limits}


def render(rows: list[dict], commit: str) -> str:
    lines = ["# Questionnaire draft (not for sending until verified)", "", f"Evidence from commit `{commit}`.", "",
             "| Id | Question | Draft answer | Confidence | Limits | Verified by |", "|---|---|---|---|---|---|"]
    lines += [f"| {r['id']} | {r['question']} | {r['answer']} | {r['confidence']} | {r['limits']} | |" for r in rows]
    return "\n".join(lines) + "\n"


def main() -> None:
    report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    questions = yaml.safe_load((ROOT / "questions.yaml").read_text(encoding="utf-8"))["questions"]
    controls = {c["id"]: c for c in report["controls"]}
    text = render([draft(q, controls) for q in questions], report["commit"])
    Path("questionnaire-draft.md").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()