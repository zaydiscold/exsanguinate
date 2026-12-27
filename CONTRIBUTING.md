# Contributing to Exsanguinate

Start with the [current workflows](README.md#workflows), [open work](PLAN.md) and [compatibility results](docs/compatibility.md). A minimal fixture and a command that demonstrates the problem are enough to start an issue. Use synthetic or redistributable inputs and include the build recipe or source and license for added fixtures.

## Repository checks

The [Linux workflow](.github/workflows/checks.yml) uses the Python 3 standard library from a clean checkout. Run the same commands from the repository root.

```sh
python3 -I harness/docs_check.py --root .
python3 -I harness/evidence_check.py
python3 -I harness/progress.py --check
python3 -I harness/scorecard.py
```

These commands audit Markdown links, recalculate statistics and totals from checked-in measurement records, and generate `build/scorecard.html`. To check documented command examples against a local executable, add `--binary build/exsanguinate` to the documentation check. The saved measurements come from the native runs described in the [measurement guide](docs/compatibility.md).

## Native validation

Follow the [build prerequisites](README.md#build) for the pinned Blood compiler and matching source tree. The documented native setup was tested on Apple silicon. From the repository root, bootstrap the compiler and run the Blood tests with targeted lint.

```sh
python3 -I harness/bootstrap.py
python3 -I harness/build.py --test --lint
build/exsanguinate --help
```

Use the relevant harness in [harness/](harness) for a focused change. The [development Mac reproduction guide](docs/compatibility.md#reproduce-on-the-development-mac) lists the additional prerequisites and commands for Ghidra headless, native reference comparisons, offline Chromium and benchmark runs.

In a pull request, record the commands you ran, the Exsanguinate revision, the host and relevant tool versions, and any skipped checks. For compatibility changes, describe the exact behavior and fixture compared. For performance changes, report both build configurations, equivalent outputs, sample counts and the raw measurements.
