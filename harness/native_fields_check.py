"""Recompile native C for small typed programs. Only use the trusted installed test corpus."""
import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from decompiler_native_check import A64, LOW, X64, fixture, run

PREAMBLE = r"""
#include <stdint.h>
#include <string.h>
#include <assert.h>
typedef int16_t int2;
typedef uint16_t uint2;
typedef int32_t int4;
typedef uint32_t uint4;
typedef int64_t int8;
typedef uint64_t uint8;
typedef float float4;
typedef double float8;
"""


def execute(directory, code):
    source = directory / 'test.c'
    program = directory / 'test'
    source.write_text(PREAMBLE + code)
    subprocess.run(['clang', '-std=c11', '-O2', '-fwrapv', '-fno-inline', '-Wall', '-Werror',
                    source, '-o', program], check=True, timeout=30)
    subprocess.run([program], check=True, timeout=30)


def independent(binary, directory):
    # Compiled with clang -O2 -ffreestanding -c, once per architecture.
    # void update(Descriptor *q, int addend) { q->item.n = addend + 3; }
    cases = [(A64, '280c0011080400b9c0035fd6'), (X64, '554889e583c6038977045dc3')]
    path = directory / 'opaque.xml'
    for arch, data in cases:
        def trial(lines):
            fixture(path, arch=arch, chunks=[(LOW, data)], symbols=[(LOW, 'update')], script=lines)
            return run(binary, 'trial', path)
        commands = ['lo fu update', 'print C']
        definitions = ['parse line union Cell { int4 n; float4 real; };',
                       'parse line struct Descriptor { char tag; Cell item; };',
                       'parse line extern void update(Descriptor *q,int4 addend);']
        raw = trial(commands)
        typed = trial(definitions + commands)
        assert '(q->item).n = addend + 3;' in typed, typed
        assert trial(commands + definitions + ['print C']) == raw + typed
        ambiguous = 'parse line union Cell { int4 n; int4 other; };'
        padded = 'parse line struct Descriptor { char tag; int8 other; Cell item; };'
        assert trial([ambiguous, *definitions[1:], *commands]) == raw
        assert trial([definitions[0], padded, definitions[2], *commands]) == raw
        assert trial([*definitions, definitions[-1], *commands]) == raw
        alternate = [s.replace('item', 'content').replace('addend', 'input')
                     .replace(' q,', ' base,').replace('*q,', '*base,') for s in definitions]
        assert '(base->content).n = input + 3;' in trial(alternate + commands)
        execute(directory, r"""
typedef union { int4 n; float4 real; } Cell;
typedef struct { char tag; Cell item; } Descriptor;
""" + typed + r"""
int main(void) {
    for (uint4 i = 0; i < 10000; ++i) {
        Descriptor actual, expected;
        memset(&actual, 0x56, sizeof actual);
        memcpy(&expected, &actual, sizeof actual);
        uint4 delta = 2654435761u * i;
        expected.item.n = (int4)(delta + 3u);
        update(&actual, (int4)delta);
        assert(!memcmp(&actual, &expected, sizeof expected));
    }
}
""")
    print('Both architectures passed visibility, alternate naming, ambiguous fields, padding, '
          'duplicate declarations and 20,000 recompiled whole-object comparisons')


def select(text, name):
    for definition in text.split('\n}\n'):
        if re.search(rf'\b{name}\(', definition.partition('\n')[0]):
            return definition + '\n}\n'
    raise AssertionError(f'Missing {name}')


def installed(binary, directory, datatests):
    source = datatests / 'union_datatype.xml'
    text = run(binary, 'trial', source)
    merged = select(text, 'fillin')
    assert 'ptr[i].ifield' in merged and 'int4 i;' in merged, merged
    # A shift of one word must break the association to the promoted slot.
    original = source.read_text()
    changed = original.replace('s0xfffffffffffffff4 int4 i<', 's0xfffffffffffffff0 int4 misplaced<', 1)
    assert changed != original
    path = directory / 'shifted.xml'
    path.write_text(changed)
    assert 'misplaced' not in select(run(binary, 'trial', path), 'fillin')
    declarations = r"""
typedef union { int4 a; int4 arr[10]; } afunion;
typedef union { int4 ifield; float4 ffield; } simpunion;
typedef union { int4 a; int4 *ptr; char c; } uneven;
typedef struct { int4 type; uneven value; } structuneven;
typedef union { int8 mylong; int4 *myptr; float8 mydouble; } myunion;
typedef union { int4 myint; float4 myfloat; } myalt;
typedef struct { int4 type; myalt value; } mystruct;
typedef struct { int4 aIntField; float4 aFloatField; } structa;
typedef struct { char bCharField; int4 bIntField; } structb;
typedef union { int8 longField; structa *a; structb *b; } optionunion;
static int4 recorded;
static void displayint(int4 n) { recorded = n; }
static void displaychar(char c) { recorded = c; }
"""
    names = ('fillin', 'access', 'getvalue2', 'testvalue', 'setvalue3',
             'getvalue3', 'process', 'getvalue4', 'setval5')
    selected = ''.join(select(text, name) for name in names)
    assert '(*)(' not in selected and 'data_' not in selected
    execute(directory, declarations + selected + r"""
int main(void) {
    for (int4 sample = -5000; sample < 5000; ++sample) {
        simpunion entries[10];
        int4 mode = sample & 1;
        fillin(entries, 10, mode);
        afunion values;
        for (int j = 0; j < 10; ++j) {
            if (mode) assert(entries[j].ffield == (float)j);
            else assert(entries[j].ifield == j + 10);
            values.arr[j] = sample + j;
        }
        assert(access(&values, mode, 6) == sample + (mode ? 6 : 0));
        uneven u = {.ptr = &sample};
        getvalue2(u, 1); assert(recorded == sample + 10);
        u.c = (char)sample;
        getvalue2(u, 0); assert(recorded == (char)sample);
        u.a = sample;
        getvalue2(u, 2); assert(recorded == sample + 100);
        structuneven obj = {.type = 1, .value = {.ptr = &sample}};
        getvalue4(&obj); assert(recorded == sample + 10);
        myunion value = {.mylong = sample};
        assert(testvalue(value, 0) == sample + 10);
        value.myptr = &sample;
        assert(testvalue(value, 1) == sample + 3);
        value.mydouble = sample + 0.25;
        assert(testvalue(value, 2) == (int)(sample + 33.25));
        mystruct pair = {.type = mode};
        setvalue3(&pair, sample, sample);
        assert(getvalue3(&pair) == (mode ? sample + 30 : (int)((sample + 5.5) * 1.5)));
        structa a = {sample, sample + 0.5f};
        structb b = {(char)sample, sample * 2};
        optionunion choice = {.a = &a};
        assert(process(&choice, 0) == sample + 10);
        assert(process(&choice, 1) == (int)(sample + 5.5));
        choice.b = &b;
        assert(process(&choice, 2) == (char)sample);
        assert(process(&choice, 3) == sample * 2);
        choice.longField = sample;
        assert(process(&choice, 4) == sample);
        myalt alt;
        setval5(&alt, mode, sample);
        if (mode) assert(alt.myfloat == (float)sample + 20.0f);
        else assert(alt.myint == sample + 10);
    }
}
""")
    print('Recompiled nine union functions over 10,000 inputs and checked stack slot provenance')
    arrays = select(run(binary, 'trial', datatests / 'ptrtoarray.xml'), 'ptrToArray')
    assert '(*)(' not in arrays
    execute(directory, r"""
static int4 *pointers[4];
static int count;
static void display(int4 (*p)[16]) { pointers[count++] = *p; }
static void displayLow(int4 *p) { pointers[count++] = p; }
""" + arrays + r"""
int main(void) {
    int4 rows[16][16];
    for (int n = -5000; n < 5000; ++n) {
        count = 0;
        int4 (*result)[16] = ptrToArray(rows, n);
        assert(count == 4 && result == rows + (n == 10 ? 8 : 0));
        assert(pointers[0] == rows[1] && pointers[1] == rows[2]);
        assert(pointers[2] == *result && pointers[3] == *result);
    }
}
""")
    print('Recompiled pointer-to-array return and checked all four calls over 10,000 inputs')


def transport(binary, directory):
    # The caller sets two integer slots but a single eight-byte record uses only the first.
    path = directory / 'record-call.xml'
    code = 'bf07000000be0b000000e8f10f0000b805000000c3'
    decl = 'parse line extern void sink(Record arg);'
    record = 'parse line struct Record { int4 x; int4 y; };'
    mapping = 'map function r0x5000 sink nocode'
    commands = ['lo fu caller', 'print C']

    def trial(*script):
        fixture(path, chunks=[(LOW, code)], symbols=[(LOW, 'caller')], script=script)
        return run(binary, 'trial', path)

    raw = trial(record, mapping, *commands)
    typed = trial(record, mapping, decl, *commands)
    assert typed != raw and re.search(r'\(7\);', typed), typed
    assert trial(record, decl, mapping, *commands) == raw
    assert trial(record, mapping, decl, decl, *commands) == raw
    assert trial(record, mapping, *commands, decl, 'print C') == raw + typed
    for other in ('float4', 'int8'):
        assert trial(record.replace('int4', other), mapping, decl, *commands) == raw
    print('Record call arity, print scope, conflicts and unsupported layouts passed')


def frames(binary, directory, datatests):
    # Keep opaque calls intact. Compile without linking or invoking their original addresses.
    text = run(binary, 'trial', datatests / 'partialsplit.xml')
    code = PREAMBLE + """
typedef struct { int4 a; int2 b, c; int4 d; } myfoo;
typedef struct { int2 A, B; uint4 C; } otherfoo;
"""
    for name, offsets in [('storealone', {'stackfoo': 44}),
                          ('copy', {'stackother': 36, 'stackmy': 28}),
                          ('copyconst', {'stackconst': 28})]:
        body = select(text, name)
        marker = 'uint8_t *frame_end = local_frame.raw + sizeof local_frame.raw;'
        assert body.count(marker) == 1, body
        checks = [f'_Static_assert(__builtin_offsetof(__typeof__(local_frame), {field})'
                  f' + {distance} == sizeof local_frame.raw, "{field} offset");'
                  for field, distance in offsets.items()]
        code += body.replace(marker, '\n'.join([marker, *checks]))
    source = directory / 'frames.c'
    source.write_text(code)
    subprocess.run(['clang', '-std=c11', '-Wall', '-Werror', '-fsyntax-only', source],
                   check=True, timeout=30)
    print('Clang verified four mapped offsets in three frames with opaque calls')


def relative(binary, directory, datatests):
    original = (datatests / 'pointersub.xml').read_text()
    path = directory / 'relative.xml'

    def trial(source):
        path.write_text(source)
        return run(binary, 'trial', path)

    parent = trial(original)
    assert 'return ADJ(ptr);' in parent and 'ptr->b = 9.5;' in parent
    altered = original.replace('outB', 'status').replace('outer_rel', 'cursor').replace('getOuter', 'owner')
    renamed = trial(altered)
    assert 'owner(cursor ptr)' in renamed and 'ADJ(ptr)->status = 10;' in renamed
    for offset in ['0', '3', '8', '40']:
        assert 'ADJ(' not in trial(original.replace('offset 16', f'offset {offset}'))
    changed = trial(original.replace('0000000000002340', '0000000000001540'))
    assert 'ptr->b = 5.25;' in changed and '9.5' not in changed
    script = (datatests / 'pointerrel.xml').read_text()
    loop = trial(script)
    assert 'ADJ(' in loop and '(*)(' not in loop and '(*)(' not in parent
    assert 'ADJ(' not in trial(script.replace('piStack_10', 'piStack_18'))
    assert 'ADJ(' not in trial(script.replace('offset 8', 'offset 12'))
    altered = trial(script.replace('ptrrel', 'current').replace('iSum', 'total'))
    assert 'ADJ(current)->c' in altered and 'int4 total;' in altered
    execute(directory, r"""
#include <stddef.h>
#include <math.h>
typedef uint8_t uint1;
typedef struct { int8 a; float8 b; char c; } InnerStruct;
typedef struct { int8 outA, outB; InnerStruct inner; } OuterStruct;
typedef InnerStruct *outer_rel;
#define ADJ(p) ((OuterStruct *)((uintptr_t)(p) - offsetof(OuterStruct, inner)))
""" + parent + r"""
#undef ADJ
typedef struct { int4 a; float4 b; int4 c, d, arr[16]; } mystruct;
typedef int4 *myptroff;
#define ADJ(p) ((mystruct *)((uintptr_t)(p) - offsetof(mystruct, c)))
""" + loop + r"""
int main(void) {
    mystruct rows[17];
    for (uint4 k = 0; k < 10000; k++) {
        OuterStruct before, actual;
        memset(&before, (int)k, sizeof before);
        memcpy(&actual, &before, sizeof before);
        before.outB = 10;
        before.inner.b = 9.5;
        assert(getOuter(&actual.inner) == &actual);
        assert(!memcmp(&before, &actual, sizeof actual));
        float4 sum = 10.0f;
        uint4 total = 0;
        int n = (int)(k % 19) - 1;
        for (int j = 0; j < n; ++j) {
            rows[j].c = (int4)(0x9e3779b9u * (k+j));
            rows[j].d = (int4)(0xff12345bu * (k-j));
            rows[j].b = ((int)(k % 31) - j) * 0.5f;
            if ((k % 17) == 0 && j == 0) rows[j].b = NAN;
            if ((k % 23) == 0 && j == 1) rows[j].b = INFINITY;
            sum += rows[j].b;
            total += (uint4)rows[j].c + (uint4)rows[j].d;
        }
        if (sum > 21.0f) total += 5;
        assert((uint4)process_array(rows,n) == total);
    }
}
""")
    print('Relative pointers passed alternate layouts, names and 10,000 record and loop cases')


def matrices(binary, directory, datatests):
    for name, shape in [('twodim', '[3][5]'), ('threedim', '[100][200][10]')]:
        path = datatests / f'{name}.xml'
        body = run(binary, 'trial', path)
        assert 'myarray[globindex]' in body and '(*)(' not in body and 'data_' not in body
        original = path.read_text()
        changed = directory / 'other-grid.xml'
        changed.write_text(original.replace('myarray', 'othergrid').replace('globindex', 'row'))
        assert 'othergrid[row]' in run(binary, 'trial', changed)
        check = r"""
    for (uint4 k = 0; k < 10000; ++k) {
        globindex = k % 3;
        int src = k % 5, dst = (k/5) % 5;
        uint4 value = 0x80000001u * k;
        if (k == 0) value = 0x7fffffffu;
        myarray[globindex][src] = (int4)value;
        memcpy(expected, myarray, sizeof expected);
        expected[globindex][dst] = (int4)(value + 10);
        assert((uint4)array_access(src,dst) == value);
        assert(!memcmp(expected, myarray, sizeof expected));
    }
""" if name == 'twodim' else r"""
    for (uint4 k = 0; k < 1000; ++k) {
        globindex = k % 100;
        int src = k % 10, dst = (k/10) % 10;
        for (int j = 20; j < 30; ++j) {
            myarray[globindex][j][src] = (int4)(2654435761u * (k+j));
            expected[globindex][j][src] = myarray[globindex][j][src];
            expected[globindex][j][dst] = expected[globindex][j][src];
        }
        assert(array_access(src,dst) == expected[globindex][29][src]);
        assert(!memcmp(expected, myarray, sizeof expected));
    }
"""
        execute(directory, f'int4 myarray{shape}, expected{shape}, globindex;\n' + body
                + 'int main(void) {\n' + check + '}\n')
    print('Two- and three-dimensional array updates passed 11,000 complete array comparisons')


def packed(binary, directory, datatests):
    def emitted(name, *functions):
        text = run(binary, 'trial', datatests / f'{name}.xml')
        if functions:
            text = ''.join(select(text, item) for item in functions)
        assert '(*)(' not in text and 'data_' not in text
        return text

    code = (emitted('concat') + emitted('packstructaccess') + emitted('impliedfield')
            + emitted('partialsplit', 'copyloadstore', 'storeconst')
            + emitted('dupptr', 'loadstore_ptrfieldarray', 'sameindex', 'sameindex_samefield'))
    execute(directory, r"""
typedef struct { int4 A, B; } foo;
typedef struct { int2 a, b, c, d; } fooshort;
static foo record;
static fooshort globshort, observed;
static void structparam(foo p) { record = p; }
static void structshort(fooshort p) { observed = p; }
typedef struct { int4 a; int2 b, c; } tinystruct;
static tinystruct getstruct(int4 x) {
    return (tinystruct){ x ^ 0x5678, (int2)(x >> 16), (int2)x };
}
typedef union { int4 myint; float4 myfloat; } myalt;
typedef struct { int4 a; myalt u; } packstruct;
typedef struct { int4 a; int2 b, c; int4 d; } myfoo;
typedef struct { int2 A, B; uint4 C; } otherfoo;
typedef struct { int4 a, b, arr1[16], arr2[16]; } arraystruct;
typedef struct { int4 c, d, e; } substruct;
typedef struct { int4 a, b; substruct arr1[10], arr2[10]; } hierarchy;
static void initstruct(arraystruct *s) { s->a = 76; }
""" + code + r"""
int main(void) {
    for (uint4 k = 0; k < 10000; ++k) {
        uint4 x = k * 2654435761u, y = (x >> 17) ^ (x << 11);
        foo out = concatreturn(x,y);
        concatregparam(x,y);
        assert(out.A == (int4)x && out.B == (int4)y && !memcmp(&out,&record,sizeof out));
        out = zerofield(x);
        assert(out.A == (int4)x && out.B == 0);
        out = zerofield2(y);
        assert(out.A == (int4)y && out.B == 0);
        fooshort pieces = { x, x >> 16, y, y >> 16 };
        fooshort got = concatreturnshort(pieces.a,pieces.b,pieces.c,pieces.d);
        assert(!memcmp(&got,&pieces,sizeof got));
        globshort = pieces;
        replaceshort(pieces.c,pieces.a);
        pieces.b = pieces.c;
        assert(!memcmp(&observed,&pieces,sizeof pieces));
        pieces.d = pieces.a;
        assert(!memcmp(&globshort,&pieces,sizeof pieces));

        tinystruct q = getstruct(x);
        assert(access(x) == (int4)((uint4)q.a + (uint4)q.b + (uint4)q.c));
        packstruct p = { .a = x, .u = { .myint = y } };
        assert(getvalue(p,0) == (int4)(x*y));
        p.u.myfloat = (int2)y + 0.75f;
        assert(getvalue(p,1) == (int4)(x + (uint4)(int4)(p.u.myfloat+3.0)));

        otherfoo src = { x, x >> 16, y };
        myfoo actual, reference;
        memset(&actual, 0x42, sizeof actual);
        memcpy(&reference,&actual,sizeof actual);
        memcpy((char*)&reference + 4,&src,sizeof src);
        copyloadstore(&actual,&src);
        assert(!memcmp(&actual,&reference,sizeof actual));
        storeconst(&actual);
        assert(actual.a == 256 && actual.b == 512 && actual.c == -1 && !actual.d);

        arraystruct table, expected;
        memset(&table,(int)k,sizeof table);
        memcpy(&expected,&table,sizeof table);
        unsigned i = k % 16;
        expected.a = 76;
        expected.arr1[i] = (expected.arr1[i] >> 3) & 15;
        loadstore_ptrfieldarray(&table,i);
        assert(!memcmp(&table,&expected,sizeof table));
        expected.arr1[i] = 7;
        expected.arr2[i] = 111;
        sameindex(&table,i);
        assert(!memcmp(&table,&expected,sizeof table));
        hierarchy rows, after;
        memset(&rows,(int)k,sizeof rows);
        memcpy(&after,&rows,sizeof rows);
        after.arr1[k % 10].d = 30;
        after.arr2[k % 10].d = 20;
        sameindex_samefield(&rows,k % 10);
        assert(!memcmp(&rows,&after,sizeof rows));
    }
}
""")
    print('Recompiled 13 record and array functions over 10,000 input sets')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sang', type=Path)
    parser.add_argument('--fixtures', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        independent(args.sang.resolve(), Path(temp))
        transport(args.sang.resolve(), Path(temp))
        if args.fixtures:
            installed(args.sang.resolve(), Path(temp), args.fixtures)
            frames(args.sang.resolve(), Path(temp), args.fixtures)
            packed(args.sang.resolve(), Path(temp), args.fixtures)
            relative(args.sang.resolve(), Path(temp), args.fixtures)
            matrices(args.sang.resolve(), Path(temp), args.fixtures)
