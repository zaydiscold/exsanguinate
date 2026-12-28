"""Exercise the native review merge and transfer commands on invented snapshots."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def encoded(value):
    return json.dumps(value, separators=(",", ":")).encode() + b"\n"


def function(address, name, data):
    return {
        "address": hex(address), "name": name, "bytes": data,
        "import": False, "blocks": [], "references": [],
    }


def project(functions, comments):
    return dict(bloodwork_project=1, processor="x86-64", strings=[],
                functions=functions, comments=comments)


def comment(address, text):
    return dict(address=hex(address), type="end-of-line", text=text)


def decision(before, after, choice):
    return dict(before=hex(before), after=hex(after), decision=choice)


def check(binary, root):
    left, right = root / "base.json", root / "target.json"
    addresses = [0x20, 0xFFFF_FFFF_FFFF_FFFF, 0x0, 0x10, 0x90, 0x2]
    destinations = [0x120, 0xFFFF_FFFF_FFFF_FFFE, 0x100, 0x110, 0x190, 0x102]
    names = ["first", "high", "zero", "withheld", "last", "second"]
    bodies = [f"aa{i:02x}2233" for i in range(len(addresses))]
    old = [function(a, n, body) for a, n, body in zip(addresses, names, bodies)]
    new = [function(a, f"sub_{a:x}", body) for a, body in zip(destinations, bodies)]
    base = project(old, [comment(a, n) for a, n in zip(addresses, names)])
    target = project(new[::-1], [comment(destinations[0], "target note wins")])
    left.write_bytes(encoded(base))
    right.write_bytes(b" \n" + encoded(target))

    def identity():
        return dict(base_sha256=sha256(left.read_bytes()).hexdigest(),
                    target_sha256=sha256(right.read_bytes()).hexdigest())

    def review(rows):
        return dict(exsanguinate_review=1, **identity(), decisions=rows)

    def row(index, choice):
        return decision(addresses[index], destinations[index], choice)

    def save(name, value):
        path = root / name
        path.write_bytes(value if isinstance(value, bytes) else encoded(value))
        return path

    def run(command, *args):
        inputs = [p for p in args if isinstance(p, Path) and p.is_file()]
        before = [p.read_bytes() for p in inputs]
        result = subprocess.run([binary, command, *args], timeout=30, capture_output=True)
        assert before == [p.read_bytes() for p in inputs], args
        return result

    def merge(*args, status=0, diagnostic=None):
        result = run("review", "merge", left, right, *args)
        assert result.returncode == status, (args, result)
        if status:
            assert not result.stdout and result.stderr, (args, result)
            if diagnostic:
                assert diagnostic in result.stderr, result
            return result.stderr
        assert not result.stderr and result.stdout, (args, result)
        return result.stdout

    accept_first, reject_first = row(0, "accept"), row(0, "reject")
    accept_high = row(1, "accept")
    reject_zero = row(2, "reject")
    accept_second, reject_second = row(5, "accept"), row(5, "reject")
    a = save("a.review.json", review([accept_first, accept_high, reject_second]))
    b = save("b.review.json", review([reject_zero, accept_high, reject_second]))
    c = save("c.review.json", review([accept_second, reject_first]))
    empty = save("empty.review.json", review([]))
    assert merge(a, b) == encoded(review([reject_zero, reject_second, accept_first, accept_high]))
    assert merge(empty, empty) == encoded(review([]))
    assert merge(a, a, empty) == encoded(review([reject_second, accept_first, accept_high]))

    conflicts = [
        dict(before=r["before"], after=r["after"], state="undecided", choices=["accept", "reject"])
        for r in (accept_second, accept_first)
    ]
    report = encoded(dict(exsanguinate_review_conflicts=1, **identity(), conflicts=conflicts))
    assert merge(a, b, c, status=3) == report
    assert merge(c, b, a, a, empty, status=3) == report
    reversed_a = save("reversed.review.json", review([reject_second, accept_high, accept_first]))
    assert merge(c, reversed_a, b, status=3) == report
    # A valid conflict report has its own schema and cannot be used as a review.
    conflict_file = save("conflicts.json", report)
    refused = run("transfer", left, right, "--review", conflict_file)
    assert refused.returncode == 1 and not refused.stdout

    resolution = save("resolution.json", review([reject_first, accept_second]))
    merged = merge(c, b, a, "--resolve", resolution)
    assert merged == encoded(review([reject_zero, accept_second, reject_first, accept_high]))
    assert merged == merge(a, c, b, "--resolve", resolution)
    merged_file = save("merged.review.json", merged)
    transferred = run("transfer", left, right, "--review", merged_file)
    assert transferred.returncode == 0 and not transferred.stderr, transferred
    expected = deepcopy(target)
    for i in (1, 5):
        index = len(destinations) - 1 - i
        expected["functions"][index].update(name=names[i], original_name=new[i]["name"])
    # Transfer emits annotations in the order in which they appear in the base.
    expected["comments"] += [comment(destinations[i], names[i]) for i in (1, 5)]
    assert json.loads(transferred.stdout) == expected
    reject_all = save("reject-all.review.json", review([reject_first, reject_second]))
    only_rejects = save("only-rejects.review.json", merge(reject_all, empty))
    unchanged = run("transfer", left, right, "--review", only_rejects)
    assert unchanged.returncode == 0 and unchanged.stdout == right.read_bytes(), unchanged

    # Every resolution must cover exactly the live set. Neither a pair that
    # already agrees nor an otherwise valid omitted pair can be authorized here.
    for rows in ([reject_first], [reject_first, accept_high],
                 [reject_first, row(3, "accept")],
                 [reject_first, reject_first],
                 [reject_first, accept_second, accept_high]):
        bad = save("bad-resolution.json", review(rows))
        merge(a, b, c, "--resolve", bad, status=1)
    merge(a, b, "--resolve", resolution, status=1, diagnostic=b"current conflicts")
    withdrawn = save("withdrawn.review.json", review([accept_second]))
    merge(a, b, withdrawn, "--resolve", resolution, status=1, diagnostic=b"current conflicts")

    for path, reason in ((left, b"base project"), (right, b"target project")):
        original = path.read_bytes()
        path.write_bytes(original + b" ")
        merge(a, b, c, status=1, diagnostic=reason)
        # Check resolution staleness independently of review staleness.
        fresh_a = save("fresh-a.json", review([accept_first, reject_second]))
        fresh_c = save("fresh-c.json", review([reject_first, accept_second]))
        merge(fresh_a, fresh_c, "--resolve", resolution, status=1, diagnostic=b"resolution: " + reason)
        path.write_bytes(original)

    # An invalid late review wins over the conflicts that earlier reviews reveal.
    current = review([accept_first])
    payload = encoded(current)
    malformed = (
        dict(current, decisions=[accept_first, accept_first]),
        dict(current, decisions=[accept_first, dict(accept_first, before="0x020")]),
        dict(current, decisions=[dict(accept_first, after=accept_high["after"])]),
        dict(current, decisions=[dict(accept_first, decision="undecided")]),
        dict(current, decisions=[dict(accept_first, decision=True)]),
        dict(current, exsanguinate_review=True),
        dict(current, extra="unknown"),
        payload.replace(b'"decision":', b'"decisi\\u006fn":"accept","decision":'),
        payload.replace(b'"target_sha256":', b'"target_sha256":"","target_sha256":'),
        payload.ljust(16 * 1024 * 1024 + 1, b" "),
    )
    for invalid in malformed:
        bad = save("bad.review.json", invalid)
        merge(a, c, bad, status=2 if bad.stat().st_size > 16 * 1024 * 1024 else 1)
    merge(a, root / "missing.json", status=2)
    for args in ((a,), (a, "--resolve", resolution), (a, b, "--resolve"),
                 (a, "--resolve", resolution, b), (a, b, "--bogus", resolution)):
        result = run("review", "merge", left, right, *args)
        assert result.returncode > 0 and not result.stdout and b"usage:" in result.stderr, result

    target_bytes = right.read_bytes()
    right.write_bytes(encoded(dict(target, processor="aarch64")))
    merge(empty, empty, status=1, diagnostic=b"processors")
    right.write_bytes(b'{"functi\\u006fns":[],' + encoded(target)[1:])
    merge(empty, empty, status=1, diagnostic=b"ambiguous")
    duplicate_body = [
        function(destinations[0], "sub_120", bodies[0]),
        function(0x220, "sub_220", bodies[0]),
    ]
    right.write_bytes(encoded(project(duplicate_body, [])))
    ambiguous = save("ambiguous.review.json", review([accept_first]))
    fresh_empty = save("fresh-empty.review.json", review([]))
    merge(fresh_empty, ambiguous, status=1, diagnostic=b"not a reciprocal match")
    right.write_bytes(target_bytes)
    print("review merge checks passed")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} /path/to/exsanguinate")
    with TemporaryDirectory(prefix="exsanguinate-review-test-") as directory:
        check(Path(sys.argv[1]).resolve(strict=True), Path(directory))
