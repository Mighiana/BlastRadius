"""Benchmark the public Terraform analysis pipeline from a source checkout."""

import argparse
import json
import math
import platform
import random
import sys
import tracemalloc
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from typing import TypeVar

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from blastradius import __version__  # noqa: E402
from blastradius.graph import analyze, build_graph, compare  # noqa: E402
from blastradius.parser import parse_directory  # noqa: E402
from blastradius.security.decision import decide  # noqa: E402

SIZES = (50, 200, 800)
SEED = 42
REPEATS = 5
NOISE_MS = 1.0
T = TypeVar("T")


@dataclass
class Result:
    resources: int
    stage: str
    median_ms: float
    max_ms: float
    peak_bytes: int
    delta_ms: float | None = None
    regression: bool = False


def generate(size: int, seed: int = SEED) -> tuple[str, str]:
    rng = random.Random(seed)
    demo = (ROOT / "examples/safe/main.tf").read_text(encoding="utf-8")
    blocks = [demo]
    extra = size - demo.count('resource "')
    if extra < 0:
        raise ValueError("size is smaller than the demo")
    for i in range(extra):
        if i % 2 == 0:
            blocks.append(f'resource "aws_security_group" "sg{i}" {{ name = "sg{i}" }}')
        else:
            group = rng.randrange(0, i, 2)
            blocks.append(f"""resource "aws_instance" "vm{i}" {{
  ami = "ami-0c55b159cbfafe1f0"
  instance_type = "t3.micro"
  vpc_security_group_ids = [aws_security_group.sg{group}.id]
}}""")
    before = "\n".join(blocks) + "\n"
    return before, before.replace("10.0.0.0/24", "0.0.0.0/0", 1)


def benchmark(size: int) -> list[Result]:
    rows: list[Result] = []

    def measure(stage: str, run: Callable[[], T]) -> T:
        run()  # Warm up this stage.
        times = []
        for _ in range(REPEATS):
            start = perf_counter_ns()
            run()
            times.append((perf_counter_ns() - start) / 1_000_000)
        tracemalloc.start()
        try:
            result = run()
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        rows.append(Result(size, stage, median(times), max(times), peak))
        return result

    with TemporaryDirectory() as directory:
        path = Path(directory)
        source = path / "main.tf"
        before, after = generate(size)
        source.write_text(before, encoding="utf-8")
        baseline = analyze(build_graph(parse_directory(path)))
        source.write_text(after, encoding="utf-8")
        config = measure("parse", lambda: parse_directory(path))
        graph = measure("graph", lambda: build_graph(config))
        candidate = measure("analysis", lambda: analyze(graph))
        diff = measure("comparison", lambda: compare(baseline, candidate))
        measure("decision", lambda: decide(diff))
    return rows


def compare_run(rows: list[Result], path: Path, limit: float) -> None:
    previous = json.loads(path.read_text(encoding="utf-8"))
    medians = {(r["resources"], r["stage"]): float(r["median_ms"]) for r in previous["results"]}
    for row in rows:
        old = medians[row.resources, row.stage]
        if not math.isfinite(old) or old < 0:
            raise ValueError("invalid baseline median")
        row.delta_ms = row.median_ms - old
        row.regression = row.delta_ms > NOISE_MS and row.median_ms > old * limit


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--max-slowdown", type=float, default=1.5)
    args = parser.parse_args(argv)
    if not math.isfinite(args.max_slowdown) or args.max_slowdown < 1:
        parser.error("--max-slowdown must be a finite factor of at least 1")

    rows = [row for size in SIZES for row in benchmark(size)]
    if args.compare:
        try:
            compare_run(rows, args.compare, args.max_slowdown)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            parser.error(f"cannot compare baseline: {exc}")

    info = dict(
        python=platform.python_version(),
        platform=platform.system(),
        package_version=__version__,
        seed=SEED,
        repeats=REPEATS,
    )
    if args.json:
        print(json.dumps(dict(info, results=[asdict(row) for row in rows]), indent=2))
    else:
        print("  ".join(f"{key}={value}" for key, value in info.items()))
        print(
            "Resources  Stage        Median ms     Max ms  Peak bytes"
            + ("   Delta ms" if args.compare else "")
        )
        for row in rows:
            delta = "" if row.delta_ms is None else f"{row.delta_ms:+11.4f}"
            print(
                f"{row.resources:9}  {row.stage:11} {row.median_ms:10.4f}"
                f" {row.max_ms:10.4f} {row.peak_bytes:11}{delta}"
                + (" FAIL" if row.regression else "")
            )
    return int(any(row.regression for row in rows))


if __name__ == "__main__":
    raise SystemExit(main())
