# Scalar decompiler analysis

`drange` exposes Ghidra's CircleRange, binary32 and binary64 FloatFormat, 128-bit arithmetic, and integer bit helpers. Import it with `Dep { name: "drange", caps: [.Env, .Stdio] }`. Only the differential judge entry point uses the package capabilities.

## Circle ranges

`CircleRange.new(left, right, size, step)` uses a half-open interval with a modular domain specified in bytes. Positive power-of-two strides and equal phases at the endpoints are the normal inputs. Use `empty_range`, `boolean`, `single`, and `full` for those forms. A nonempty range with equal endpoints contains the whole stride phase. Enumerate from `get_min` and advance with `get_next(mut value)`.

`intersect` and `circle_union` return zero when the operation succeeds. A result of two means the range is disconnected or its inputs cannot be combined in one range. `minimal_container` and `widen` follow the reference's boundary choices. `translate2_op` returns `RangeComparison` with either a p-code comparison, its constant and slot, or an unconditional outcome.

`pull_back_unary`, `pull_back_binary`, and the three `push_forward` methods take numeric Ghidra p-code opcodes and byte sizes. A false result means Ghidra could not represent the transfer. The output may be partially changed on failure. `pull_back` takes a slice of `RangeInput` facts and returns the selected input ID and optional constant markup ID. The caller owns varnodes and symbol information. `ValueSetSolver` and its widening strategy are separate work.

## Float and word operations

`FloatFormat.new(size)` supports 4 and 8 bytes, the formats initialized by Ghidra 12.0.3. `get_host_float` returns decoded binary64 and the encoding's class. `get_encoding` and `convert_encoding` provide host and cross-format conversions. Use `unary` and `binary` for floating p-code, `op_trunc`, `op_int2float`, and `op_float2float` for size-sensitive conversions, and `print_decimal` for default or scientific text.

`UInt128` contains a low and high word. The public 128-bit operations return new values. `udiv128` returns quotient and remainder together, or `.None` for a zero divisor.

For a four-digit base-2³² numerator and one-digit divisor, Ghidra 12.0.3's `udiv128` can write `q[4]` past its four-element array. In the pinned arm64 oracle that overwrites the numerator's low digit. The Bloodwork division returns the mathematical quotient and remainder. The word judge checks any stock discrepancy against the overwritten-digit behavior and the native `unsigned __int128` result.

Reproduce with `python3 -I harness/drange_check.py word --first 70 --count 1`. The input high and low words are 1401992024233294564 and 6673157203809866971. The divisor is 1726763485. The pinned oracle reports quotient words 811918966 and 10314691929125841011 with remainder 473657785. The exact quotient words are 811918966 and 10314691929125841013 with remainder 1171251930. The original `multiprecision.cc` declares `uint4 q[4]` and includes the added normalization digit in the single-digit quotient loop.

## Differential checks

Use `python3 -I harness/drange_check.py range --count 5000000` and repeat with `float`. The `word` mode exercises 128-bit operations and bit helpers. Case IDs are deterministic seeds. `--first ID --count 1` reruns one case.
