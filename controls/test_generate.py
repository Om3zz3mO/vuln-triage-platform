from generate import evaluate, latest_by_name, wait_for

CONTROL = {"id": "X", "title": "t", "checks": ["a"], "files": ["f.txt"], "limits": "l"}


def run(conclusion, started="1", status="completed"):
    return {"name": "a", "conclusion": conclusion, "status": status, "started_at": started, "html_url": "u"}


def test_status(tmp_path):
    (tmp_path / "f.txt").write_text("x")
    assert evaluate(CONTROL, {"a": run("success")}, tmp_path)["status"] == "evidenced"
    assert evaluate(CONTROL, {"a": run("failure")}, tmp_path)["status"] == "failed"
    assert evaluate(CONTROL, {"a": run("skipped")}, tmp_path)["status"] == "failed"
    assert evaluate(CONTROL, {}, tmp_path)["status"] == "missing"
    assert evaluate(CONTROL, {"a": run(None, status="in_progress")}, tmp_path)["status"] == "missing"


def test_missing_file_is_not_evidenced(tmp_path):
    assert evaluate(CONTROL, {"a": run("success")}, tmp_path)["status"] == "missing"


def test_latest_run_wins():
    assert latest_by_name([run("success", "2"), run("failure", "1")])["a"]["conclusion"] == "success"


def test_wait_gives_up_after_timeout():
    ticks = iter(range(0, 100, 10))
    assert wait_for({"a"}, lambda: [], timeout=20, sleep=lambda _: None, clock=lambda: next(ticks)) == {}