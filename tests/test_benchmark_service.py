import json
from pathlib import Path

import pytest

from blastradius.parser import terraform_parser
from blastradius.security import remediation
from scripts import benchmark_service as bench

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_small_run_reports_every_area(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    for name, value in (
        ("RESOURCES", 6),
        ("HISTORY", 5),
        ("REPOSITORIES", 40),
        ("REPEATS", 2),
        ("CONCURRENCY", (2,)),
    ):
        monkeypatch.setattr(bench, name, value)
    assert bench.main(["--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    rows = {(row["group"], row["name"]): row for row in report["results"]}
    assert {group for group, _ in rows} == {"api", "queue", "worker", "github"}
    history = rows["api", "history first page"]
    assert history["queries"] > 0 and history["database_ms"] >= 0
    assert rows["queue", "2 at once"]["extra"]["checks_per_minute"] > 0
    assert rows["worker", "process"]["extra"]["peak_rss_bytes"] > 0

    saved = tmp_path / "old.json"
    for row in report["results"]:
        row["median_ms"] = 0.001
    saved.write_text(json.dumps(report), encoding="utf-8")
    assert bench.main(["--json", "--compare", str(saved)]) == 1
    assert any(row["regression"] for row in json.loads(capsys.readouterr().out)["results"])


def test_only_a_database_on_this_machine_is_accepted(capsys: pytest.CaptureFixture[str]) -> None:
    assert bench.disposable(None, False) is None
    assert bench.disposable("postgresql+psycopg://u@127.0.0.1:5432/x", False) is None
    assert bench.disposable("postgresql+psycopg://u@db.example.com/x", True) is None
    for url in (
        "postgresql+psycopg://u@/x",
        "postgresql+psycopg://u@localhost/x?host=db.example.com",
        "postgresql+psycopg://u@localhost/x?service=production",
    ):
        assert bench.disposable(url, False)
    with pytest.raises(SystemExit) as stopped:
        bench.main(["--database-url", "postgresql+psycopg://u@db.example.com/x"])
    assert stopped.value.code == 2
    assert "disposable" in capsys.readouterr().err


def test_parsed_configurations_give_the_same_plan(monkeypatch: pytest.MonkeyPatch) -> None:
    before, after = EXAMPLES / "safe", EXAMPLES / "vulnerable"
    expected = remediation.generate_safer_config(after, baseline_dir=before)
    configs = terraform_parser.parse_directory(after), terraform_parser.parse_directory(before)

    def parsed_again(*_: object) -> None:
        raise AssertionError("the Terraform files were parsed a second time")

    monkeypatch.setattr(terraform_parser, "parse_directory", parsed_again)
    plan = remediation.generate_safer_config(
        after, baseline_dir=before, config=configs[0], baseline_config=configs[1]
    )
    assert plan == expected
    assert plan.can_autofix
