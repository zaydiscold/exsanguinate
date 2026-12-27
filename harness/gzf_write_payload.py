"""Independent page-level oracle for Ghidra-generated annotation fixtures."""
from collections import Counter
from dataclasses import dataclass
import struct

from packed_archives_check import read


def u32(data, offset):
    return struct.unpack_from('>I', data, offset)[0]


@dataclass
class Leaf:
    base: int
    page: bytes

    @property
    def count(self):
        return u32(self.page, 1)

    @property
    def free(self):
        return self.first - 13 * (1 + self.count)

    @property
    def first(self):
        return u32(self.page, 8 + 13 * self.count)

    @property
    def max_inline(self):
        return (len(self.page) - 13) // 4 - 13

    def records(self):
        end = len(self.page)
        for i in range(self.count):
            slot = 21 + i * 13
            start = u32(self.page, slot)
            yield slot, self.page[slot + 4], self.page[start:end]
            end = start


def annotations(payload):
    size = u32(payload, 20)

    def leaves(page_id):
        base = (1 + page_id) * size + 5
        page = payload[base:base + size - 5]
        if page[0] == 0:
            for i in range(u32(page, 1)):
                yield from leaves(u32(page, 13 + 12 * i))
        else:
            assert page[0] == 1
            yield Leaf(base, page)

    for catalog in leaves(u32(payload, size + 11)):
        for _, indirect, meta in catalog.records():
            assert not indirect
            length = u32(meta, 0)
            name = meta[4:4 + length].decode()
            root = u32(meta, 8 + length)
            if root == 0xffffffff or u32(meta, len(meta) - 16) != 0xffffffff:
                continue
            if name == 'Comments' or name.startswith('Bookmarks'):
                for leaf in leaves(root):
                    yield name, leaf


def verify_payload(source, dest, replacements):
    """Rebuild downward in key order, retaining all unedited data including history."""
    header, before = read(source)
    new_header, after = read(dest)
    assert header == new_header and len(before) == len(after)
    expected = bytearray(before)
    seen = Counter()

    def replace(name, record):
        fields = 5 if name == 'Comments' else 1
        pos = 0 if fields == 5 else 12 + u32(record, 8)
        result = bytearray(record[:pos])
        for _ in range(fields):
            n = u32(record, pos)
            pos += 4
            if n == 0xffffffff:
                result.extend(b'\xff' * 4)
                continue
            text = record[pos:pos + n].decode()
            pos += n
            if text in replacements:
                seen[text] += 1
                text = replacements[text]
            encoded = text.encode()
            result.extend(struct.pack('>I', len(encoded)) + encoded)
        assert pos == len(record)
        return result

    for name, leaf in annotations(before):
        end = len(leaf.page)
        for slot, indirect, record in leaf.records():
            updated = record if indirect else replace(name, record)
            start = end - len(updated)
            assert start >= 13 * (leaf.count + 1)
            struct.pack_into('>I', expected, leaf.base + slot, start)
            expected[leaf.base + start:leaf.base + end] = updated
            end = start
        if end > leaf.first:
            expected[leaf.base + leaf.first:leaf.base + end] = bytes(end - leaf.first)
    assert seen == Counter(replacements.keys()), seen
    assert expected == after, next(i for i, pair in enumerate(zip(expected, after)) if pair[0] != pair[1])
    return len(after)
