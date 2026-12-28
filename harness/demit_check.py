"""Compare plain C expression, token stream, and literal output to Ghidra."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from drange_check import ROOT, build, compare


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("expr", "tokens", "literal"))
    parser.add_argument("--count", type=int, default=10000)
    parser.add_argument("--first", type=int, default=0)
    parser.add_argument("--corrupt", nargs="*", type=int, default=())
    args = parser.parse_args()
    if args.count < 1 or args.first < 0 or any(
        not args.first <= case < args.first + args.count for case in args.corrupt
    ):
        parser.error("Select a nonempty, nonnegative span containing all corruption cases")
    oracle, blood = build("demit", ROOT / "harness/demit_judge.cc", dependencies=("drange",))
    different = compare(oracle, blood, args.mode, args.first, args.count, args.corrupt)
    return int(different != sorted(set(args.corrupt)))


if __name__ == "__main__":
    raise SystemExit(main())
