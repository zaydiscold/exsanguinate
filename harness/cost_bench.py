"""Measure alternating process-cost samples on a pinned Exsanguinate and Ghidra 12.0.3."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import statistics
import struct
import sys
import xml.etree.ElementTree as ET

# Also allow python3 -I harness/cost_bench.py.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from heldout_check import (ARCHES, CLANG, DEFAULT, GHIDRA, JAVA, LLVM, ROOT, digest, dump,
                          execute, ghidra_command, load, macho_text, native_bodies, pin)

CPP = GHIDRA / "Ghidra/Features/Decompiler/src/decompile/cpp"
PROCESSORS = GHIDRA / "Ghidra/Processors"
LANGUAGES = {
    "arm64": ("AARCH64:LE:64:AppleSilicon", "default"),
    "x86_64": ("x86:LE:64:default", "gcc"),
}
STOCK_FILES = ("address compression context float globalcontext loadimage marshal opcodes pcoderaw "
               "semantics slaformat sleigh sleighbase slghpatexpress slghpattern slghsymbol space "
               "translate xml multiprecision filemanage").split()
ENV = dict(os.environ, JAVA_HOME=str(JAVA), SLEIGHHOME=str(GHIDRA))
WORKERS = r"""
import ghidra.app.decompiler.DecompileProcessFactory;
import ghidra.app.script.GhidraScript;

public class BenchWorker extends GhidraScript {
    @Override public void run() throws Exception {
        var executable = DecompileProcessFactory.class.getDeclaredField("exepath");
        executable.setAccessible(true);
        executable.set(null, getScriptArgs()[0]);
    }
}
"""


def file_metrics(path):
    return dict(path=str(path), bytes=path.stat().st_size, sha256=digest(path))


def directory_metrics(path):
    total, count = 0, 0
    for folder, _, files in os.walk(path):
        for name in files:
            f = Path(folder) / name
            if not f.is_symlink() and f.is_file():
                total += f.stat().st_size
                count += 1
    allocated = execute(["/usr/bin/du", "-sk", path])
    return dict(path=str(path), files=count, logical_bytes=total,
                allocated_kib=int(allocated["stdout"].split()[0]), du=allocated)


def setup(folder):
    oracle = folder / "oracle-decomp"
    original = ROOT / "build/oracle/decomp"
    if not oracle.exists():
        shutil.copy2(original, oracle)
    judge = folder / "stock-sleigh"
    if not judge.exists():
        objects = [ROOT / f"build/oracle/obj/{name}.o" for name in STOCK_FILES]
        dump(folder / "stock-object-identities.json", [file_metrics(f) for f in objects])
        execute([LLVM / "clang++", "-std=c++11", "-arch", "arm64", "-O2", "-w",
                 "-D__TERMINAL__", f"-I{CPP}", ROOT / "harness/slajudge.cc", *objects, "-lz", "-o", judge],
                folder / "stock-link.json")
    return oracle, judge


def metrics(result):
    stderr = result["stderr"]
    patterns = {
        "instructions": (r"(\d+)\s+instructions retired", int),
        "user_seconds": (r"([\d.]+)\s+user\s", float),
        "peak_rss_bytes": (r"(\d+)\s+maximum resident set size", int),
        "peak_footprint_bytes": (r"(\d+)\s+peak memory footprint", int),
    }
    parsed = {}
    for key, (pattern, conv) in patterns.items():
        value = re.search(pattern, stderr)
        parsed[key] = conv(value[1]) if value else None
    if result["status"] != 0 or any(parsed[k] is None for k in ("user_seconds", "peak_rss_bytes")):
        raise RuntimeError(f"Timing command failed or missing resource fields: {result['command']}")
    return parsed


def summarize(samples):
    reduced = {}
    for tool, rows in samples.items():
        reduced[tool] = {}
        for key in ("instructions", "user_seconds", "peak_rss_bytes", "peak_footprint_bytes",
                    "launcher_instructions", "main_jvm_instructions", "worker_instructions",
                    "startup_jvm_instructions", "measured_process_instructions"):
            values = [row[key] for row in rows if row.get(key) is not None]
            if values:
                reduced[tool][key] = dict(median=statistics.median(values), min=min(values), max=max(values),
                                          samples=len(values))
    return reduced


def timed_pairs(directory, commands, pairs, validate, instrument_java=False):
    samples = {name: [] for name in commands}
    order = list(commands)
    for index in range(pairs):
        ordered = order if index % 2 == 0 else list(reversed(order))
        for tool in ordered:
            command, stdin = commands[tool]
            if "ghidra" == tool:
                index_of_command = command.index("--") + 1
                timer = [*command[:index_of_command], "/usr/bin/time", "-l", *command[index_of_command:]]
            else:
                timer = ["/usr/bin/time", "-l", *command]
            tag = f"{index + 1:02d}-{tool}"
            if stdin:
                (directory / (tag + ".stdin")).write_text(stdin)
            load_before = os.getloadavg()
            java_log = directory / (tag + ".jvm.time")
            env = ENV | {"BENCH_JAVA_TIME": str(java_log)} if instrument_java else ENV
            worker_logs = directory / f"{tag}.workers"
            if instrument_java == "processes" and tool == "ghidra":
                worker_logs.mkdir(exist_ok=True)
                for old_log in worker_logs.glob("*.time"):
                    old_log.unlink()
                env |= {"BENCH_WORKER_TIME_DIR": str(worker_logs)}
            result = execute(timer, directory / (tag + ".json"), env=env, check=False,
                             seconds=150, input_data=stdin)
            observation = validate(tool, result)
            sample = metrics(result) | {"order_in_pair": ordered.index(tool), "pair": index + 1,
                                        "loadavg_before": load_before, "observation": observation}
            if tool == "ghidra":
                sample["launcher_instructions"] = sample.pop("instructions")
                # Darwin captures hardware counters for the waited-on PID.
                # In this invocation that PID is the shell; JVM/native child counts are separate.
                if instrument_java:
                    java_result = dict(command=["java"], status=0, stderr=java_log.read_text())
                    sample["main_jvm_instructions"] = metrics(java_result)["instructions"]
                if instrument_java == "processes":
                    startup = [java_log.with_name(java_log.name + suffix) for suffix in (".lookup", ".vmargs")]
                    worker = sorted(worker_logs.glob("*.time"))
                    if not worker:
                        raise RuntimeError("No native decompiler worker resource log")
                    def sum_instructions(paths):
                        return sum(metrics(dict(command=[str(path)], status=0, stderr=path.read_text()))
                                   ["instructions"] for path in paths)
                    sample["worker_instructions"] = sum_instructions(worker)
                    sample["worker_processes"] = len(worker)
                    sample["startup_jvm_instructions"] = sum_instructions(startup)
                    sample["measured_process_instructions"] = (
                        sample["main_jvm_instructions"] + sample["worker_instructions"]
                        + sample["startup_jvm_instructions"] + sample["launcher_instructions"]
                    )
                sample.pop("peak_footprint_bytes", None)
            samples[tool].append(sample)
        dump(directory / "samples.json", samples)
        print(directory.name, f"pair {index + 1}/{pairs}", flush=True)
    summary = summarize(samples)
    dump(directory / "summary.json", summary)
    return summary


def decode(folder, arch, pairs, bw, judge):
    dest = folder / f"decode-{arch}"
    dest.mkdir(exist_ok=True)
    obj, code = dest / "fixture.o", dest / "fixture.bin"
    execute([CLANG, "-arch", arch, "-O2", "-c", ROOT / "harness/bench_fixture.c", "-o", obj],
            dest / "fixture.compile.json")
    execute([LLVM / "llvm-objcopy", "--dump-section", f"__TEXT,__text={code}", obj],
            dest / "fixture.dump.json")
    snippet = code.read_bytes()
    code.write_bytes(snippet * max(1, 240000 // len(snippet)))
    language, _ = LANGUAGES[arch]
    # Match the prior raw decode workload and context rather than Apple's full Mach-O loader.
    if arch == "arm64":
        language = "AARCH64:LE:64:v8A"
    spec, = [entry for path in PROCESSORS.glob("*/data/languages/*.ldefs")
             for entry in ET.parse(path).findall("language") if entry.get("id") == language]
    sla, = PROCESSORS.glob("*/data/languages/" + spec.get("slafile"))
    pspec = ET.parse(sla.parent / spec.get("processorspec"))
    context = [item.get("name") + "=" + item.get("val")
               for item in pspec.findall("context_data/context_set/set")]

    def commands(mode):
        return dict(exsanguinate=[bw, mode, sla, code, "4096", *context],
                    cpp=[judge, sla, code, "4096", mode, *context])

    outputs = {}
    for name, command in commands("sweep").items():
        result = execute(command, dest / f"{name}.sweep.json")
        outputs[name] = result["stdout"]
    if not outputs["cpp"] or outputs["cpp"] != outputs["exsanguinate"]:
        raise RuntimeError(f"{arch}: assembly and p-code differ; cost comparison refused")
    dump(dest / "input.json", dict(arch=arch, language=language, fixture=file_metrics(code),
                                  sla=file_metrics(sla), lines=outputs["cpp"].count("\n"),
                                  output_sha256=sha256(outputs["cpp"].encode()).hexdigest()))
    counters = []

    def validate(_, result):
        match = re.search(r"\binstructions (\d+) ops (\d+) check ([0-9a-f]+)", result["stdout"])
        if not match:
            raise RuntimeError("Decode counters missing")
        work = tuple(match.groups())
        if counters and work != counters[0] or int(work[0]) == 0:
            raise RuntimeError(f"Decode work changed: {work} vs {counters}")
        if not counters:
            counters.append(work)
        return dict(decoded=int(work[0]), pcode_operations=int(work[1]), checksum=work[2])

    return timed_pairs(dest, {k: (v, None) for k, v in commands("time").items()}, pairs, validate)


def image_sections(path):
    data = path.read_bytes()
    segments, = struct.unpack_from("<I", data, 16)
    cursor = 32
    for _ in range(segments):
        cmd, length = struct.unpack_from("<2I", data, cursor)
        if cmd == 0x19:
            sections, = struct.unpack_from("<I", data, cursor + 64)
            for index in range(sections):
                start = cursor + 72 + index * 80
                name, seg, address, size, off, _, _, _, flags = struct.unpack_from("<16s16sQQ5I", data, start)
                if size and off and (flags & 0xff) not in (1, 0xc, 0x12):
                    section = data[off:off + size]
                    if len(section) != size:
                        raise ValueError(f"Invalid section range in {path}")
                    yield name.rstrip(b"\0").decode(), seg.rstrip(b"\0").decode(), address, section
        cursor += length


def cpp_input(directory, arch, binary, raw):
    language, compiler = LANGUAGES[arch]
    sections = list(image_sections(binary))
    text_address, code = macho_text(binary)
    addresses = sorted(address for address, (status, _) in native_bodies(raw).items()
                       if not status.startswith(" import ") and text_address <= address < text_address + len(code))
    if not addresses:
        raise RuntimeError("No Exsanguinate decompilation attempts in __text")
    reference = ET.Element("decompilertest")
    image = ET.SubElement(reference, "binaryimage", arch=f"{language}:{compiler}")
    for name, seg, address, content in sections:
        item = ET.SubElement(image, "bytechunk", space="ram", offset=hex(address),
                             readonly=str(seg == "__TEXT").lower())
        text = content.hex()
        item.text = "\n" + "\n".join(text[i:i+64] for i in range(0, len(text), 64)) + "\n"
    selected = {}
    for address in addresses:
        name = f"bench_{address:x}"
        ET.SubElement(image, "symbol", space="ram", offset=hex(address), name=name)
        selected[address] = name
    ET.SubElement(reference, "script")
    xml = directory / "binary.xml"
    ET.ElementTree(reference).write(xml, encoding="unicode")
    commands = [f"load test file {xml}", "option integerformat hex"]
    for symbol in selected.values():
        commands += [f"load function {symbol}", "decompile", "print C"]
    return selected, "\n".join([*commands, "quit", ""])


def decomp(folder, evidence, arch, pairs, bw, oracle):
    dest = folder / f"decomp-native-{arch}"
    dest.mkdir(exist_ok=True)
    binary = evidence / "full.dylib"
    plain = load(evidence / "exsanguinate.decomp.json")
    if plain["status"] != 0:
        raise RuntimeError(f"Native export unavailable: {evidence}")
    selected, script = cpp_input(dest, arch, binary, plain["stdout"])
    dump(dest / "input.json", {"file": file_metrics(binary), "entry_addresses": list(map(hex, selected))})
    commands = {"exsanguinate": ([bw, "decomp", binary], None), "cpp": ([oracle], script)}

    def validate(tool, result):
        if tool == "exsanguinate":
            entries = native_bodies(result["stdout"])
            assert selected.keys() <= entries.keys()
            completed = sum(not entries[a][0] for a in selected)
            return dict(attempts=len(selected), completed=completed, emitted_bytes=len(result["stdout"]))
        attempted = result["stdout"].count("[decomp]> load function ")
        printed = result["stdout"].count("[decomp]> print C")
        compiled_bodies = len(set(re.findall(r"(?m)^\w[^\n]* (bench_[0-9a-f]+)\(", result["stdout"])))
        if attempted != len(selected) or printed != len(selected):
            raise RuntimeError(f"C++ attempted {attempted}, printed {printed}, expected {len(selected)}")
        return dict(attempts=attempted, c_bodies=compiled_bodies, emitted_bytes=len(result["stdout"]))

    return timed_pairs(dest, commands, pairs, validate)


def instrumented_launcher(dest, instrument_workers=False):
    mirror = dest / "launcher"
    mirror.mkdir(exist_ok=True)
    for name in ("analyzeHeadless", "launch.sh"):
        original = GHIDRA / "support" / name
        content = original.read_text()
        if name == "launch.sh":
            content = content.replace('SUPPORT_DIR="${0%/*}"', f'SUPPORT_DIR="{GHIDRA / "support"}"')
            before = 'set -o noglob; "${JAVA_CMD}"'
            after = 'set -o noglob; /usr/bin/time -l -o "${BENCH_JAVA_TIME:?}" "${JAVA_CMD}"'
            if content.count(before) != 1:
                raise ValueError("Unexpected Ghidra foreground launch command")
            content = content.replace(before, after)
            if instrument_workers:
                for operation, suffix in (("-save", "lookup"), ("-vmargs", "vmargs")):
                    lines = content.splitlines(keepends=True)
                    matches = [i for i, line in enumerate(lines) if operation in line and line == line.lstrip() and
                               '"${JAVA_CMD}" -cp "${LS_CPATH}" LaunchSupport' in line]
                    if len(matches) != 1:
                        raise ValueError(f"Ghidra JVM startup command changed: {operation}")
                    index = matches[0]
                    timer = '/usr/bin/time -l -o "${BENCH_JAVA_TIME:?}.' + suffix + '" '
                    lines[index] = lines[index].replace('"${JAVA_CMD}"', timer + '"${JAVA_CMD}"', 1)
                    content = "".join(lines)
        local = mirror / name
        local.write_text(content)
        local.chmod(0o755)
    return mirror / "analyzeHeadless"


def worker_wrapper(dest):
    path = dest / "time-decompiler"
    worker = GHIDRA / "Ghidra/Features/Decompiler/os/mac_arm_64/decompile"
    path.write_text(f"""#!{sys.executable}
import os
from pathlib import Path
import signal
import subprocess

# Ghidra terminates the wrapper and closes its protocol pipes when disposing.
# Keep time alive until the engine sees EOF and flushes its resource report.
signal.signal(signal.SIGTERM, lambda *_: None)
log = Path(os.environ["BENCH_WORKER_TIME_DIR"]) / f"{{os.getpid()}}.time"
raise SystemExit(subprocess.call(["/usr/bin/time", "-l", "-o", log, {str(worker)!r}]))
""")
    path.chmod(0o755)
    return path


def whole(folder, evidence, arch, pairs, bw, instrument_java=False):
    mode = {False: "whole-headless", True: "whole-jvm", "processes": "whole-processes"}[instrument_java]
    dest = folder / f"{mode}-{arch}"
    dest.mkdir(exist_ok=True)
    binary = evidence / "full.dylib"
    manifest = evidence / "selection.tsv"
    selected = len(manifest.read_text().splitlines())
    report = dest / "export"
    headless = ghidra_command(evidence.parent, [binary], report, manifest)
    if instrument_java:
        headless[headless.index("--") + 1] = instrumented_launcher(dest, instrument_java == "processes")
    if instrument_java == "processes":
        launcher = worker_wrapper(dest)
        java_script_path = Path(headless[headless.index("-scriptPath") + 1])
        (java_script_path / "BenchWorker.java").write_text(WORKERS)
        position = headless.index("-postScript")
        headless[position:position] = ["-preScript", "BenchWorker.java", launcher]
    commands = {
        "exsanguinate": ([bw, "decomp", binary], None),
        "ghidra": (headless, None),
    }
    dump(dest / "input.json", {"file": file_metrics(binary), "selection": selected})

    def validate(tool, result):
        if tool == "exsanguinate":
            _, code = macho_text(binary)
            addresses = set(native_bodies(result["stdout"]))
            base, _ = macho_text(binary)
            requested = {base + int(line.split()[0], 16) for line in manifest.read_text().splitlines()}
            return dict(selected=selected, present=len(addresses & requested), text_bytes=len(code))
        exported = report / binary.name
        rows = (exported / "status.tsv").read_text().splitlines()
        if len(rows) != selected:
            raise RuntimeError(f"Headless emitted {len(rows)} result rows, expected {selected}")
        funcs = len(list(exported.glob("*.c")))
        evidence = sorted(p.name for p in exported.glob("*.c"))
        dump(dest / "last-export.json", {"statuses": rows, "c_files": evidence})
        for file in sorted(exported.iterdir()):
            file.unlink()
        return dict(selected=selected, c_bodies=funcs)

    return timed_pairs(dest, commands, pairs, validate, instrument_java=instrument_java)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase", choices=("decode", "decomp", "whole", "whole-jvm", "whole-processes", "size"))
    p.add_argument("--folder", type=Path, default=DEFAULT)
    p.add_argument("--arch", choices=ARCHES)
    p.add_argument("--pairs", type=int, default=6)
    args = p.parse_args()
    if args.pairs < 5:
        p.error("Need at least five alternating pairs")
    folder = args.folder.resolve()
    bw = pin(folder)
    dest = folder / "cost"
    dest.mkdir(exist_ok=True)
    oracle, judge = setup(dest)
    if args.phase == "size":
        wrapper = GHIDRA / "support/analyzeHeadless"
        worker = GHIDRA / "Ghidra/Features/Decompiler/os/mac_arm_64/decompile"
        properties = GHIDRA / "Ghidra/application.properties"
        dump(dest / "sizes.json", {
            "exsanguinate": file_metrics(bw), "cpp_decomp": file_metrics(oracle),
            "cpp_sleigh": file_metrics(judge), "ghidra_worker": file_metrics(worker),
            "headless_launcher": file_metrics(wrapper), "ghidra_distribution": directory_metrics(GHIDRA),
            "external_processors": directory_metrics(PROCESSORS), "ghidra_version": properties.read_text(),
            "external_java": directory_metrics(JAVA),
            "host": {cmd[0]: execute(cmd) for cmd in (["/usr/bin/sw_vers"], ["/usr/bin/uname", "-m"],
                                                     [str(CLANG), "--version"])},
            "exsanguinate_dynamic_dependencies": execute(["/usr/bin/otool", "-L", bw]),
        })
        return
    for arch in ARCHES:
        if args.arch and arch != args.arch:
            continue
        evidence = folder / f"{arch}-O2"
        if args.phase == "decode":
            decode(dest, arch, args.pairs, bw, judge)
        elif args.phase == "decomp":
            decomp(dest, evidence, arch, args.pairs, bw, oracle)
        else:
            whole(dest, evidence, arch, args.pairs, bw, instrument_java="processes" if args.phase == "whole-processes" else args.phase == "whole-jvm")


if __name__ == "__main__":
    main()
