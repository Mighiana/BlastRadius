# Analysis engine benchmark

Run from the repository root with the core dependencies installed.
Keep the saved report outside version control.

```sh
python scripts/benchmark.py
python scripts/benchmark.py --json > old.json
python scripts/benchmark.py --compare old.json
python scripts/benchmark.py --compare old.json --max-slowdown 1.25 --json
```

Use the same machine, Python environment and workload for both runs.
Keep other activity low. The script builds temporary Terraform files from
the safe demo and adds security groups and instances linked using seed 42.
One line changes the SSH source from a private subnet to the internet.

The script prepares the baseline once per size. It then measures parsing
the changed file, building its graph, analyzing it, comparing the two
analyses and making the deployment decision. Each stage gets one warm-up
and five timed calls. Median and maximum are wall times in milliseconds.
Peak bytes are Python allocations tracked by `tracemalloc` during a separate
call for each stage. They exclude previously allocated inputs and do not
represent total process memory.

Delta is the current median minus the saved median for that size and stage.
A row marked FAIL exceeds both the slowdown factor (default 1.5 times the
saved median) and a 1 ms increase. Any such row gives exit 1. Otherwise
the run exits 0. Invalid arguments and missing baseline rows give exit 2.

These measurements exclude startup, input generation, baseline preparation,
reporting and the UI. They do not cover Terraform execution, cloud calls
or other graph shapes.

## Example from one local run

Linux, Python 3.13.18, BlastRadius 0.1.0. These values are illustrative.

| Resources | Stage | Median ms | Max ms | Peak bytes |
| ---: | --- | ---: | ---: | ---: |
| 50 | Parse | 28.0199 | 44.9396 | 4200016 |
| 50 | Graph | 2.0817 | 3.3254 | 79088 |
| 50 | Analysis | 0.1088 | 0.1435 | 7111 |
| 50 | Comparison | 0.0624 | 0.0814 | 10392 |
| 50 | Decision | 0.1684 | 0.2177 | 4554 |
| 200 | Parse | 123.2020 | 313.9556 | 4472842 |
| 200 | Graph | 6.0011 | 6.3839 | 299492 |
| 200 | Analysis | 0.1580 | 0.1990 | 20031 |
| 200 | Comparison | 0.1434 | 0.1697 | 35808 |
| 200 | Decision | 0.1920 | 0.2251 | 4490 |
| 800 | Parse | 750.8527 | 1256.0623 | 17422509 |
| 800 | Graph | 73.0210 | 89.8581 | 1157540 |
| 800 | Analysis | 1.0065 | 1.3359 | 78112 |
| 800 | Comparison | 1.4519 | 1.9273 | 137168 |
| 800 | Decision | 0.9271 | 1.0005 | 4426 |
