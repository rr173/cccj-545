"""Tests for streaming ELF load-plan generation."""

import json
import os
import re
import struct
import tempfile
import unittest

import bincopy


KiB = 1024
MiB = 1024 * KiB


def build_elf(path, specs, entry=None, elf_class=64, endian='<', machine=None):
    """Build a small valid ELF from PT_LOAD-like dictionaries."""

    if elf_class == 64:
        header_size = 64
        ph_size = 56
        phoff = header_size
        if machine is None:
            machine = 62
        header_format = endian + 'HHIQQQIHHHHHH'
        ph_format = endian + 'IIQQQQQQ'
        elf_class_code = 2
    else:
        header_size = 52
        ph_size = 32
        phoff = header_size
        if machine is None:
            machine = 3
        header_format = endian + 'HHIIIIIHHHHHH'
        ph_format = endian + 'IIIIIIII'
        elf_class_code = 1

    data_encoding = 2 if endian == '>' else 1
    ident = (b'\x7fELF'
             + bytes([elf_class_code, data_encoding, 1, 0])
             + b'\x00' * 8)

    cursor = phoff + len(specs) * ph_size
    placements = []
    for spec in specs:
        data = bytes(spec.get('data', b''))
        offset = spec.get('offset')
        if offset is None:
            offset = cursor
            cursor += len(data)
        memsz = spec.get('memsz', len(data))
        placements.append((offset, data, memsz))

    image = bytearray(cursor)
    if entry is None:
        entry = specs[0]['vaddr']

    if elf_class == 64:
        header_fields = struct.pack(
            header_format, 2, machine, 1, entry, phoff, 0, 0,
            header_size, ph_size, len(specs), 64, 0, 0)
    else:
        header_fields = struct.pack(
            header_format, 2, machine, 1, entry, phoff, 0, 0,
            header_size, ph_size, len(specs), 40, 0, 0)

    image[:header_size] = ident + header_fields

    for index, spec in enumerate(specs):
        offset, data, memsz = placements[index]
        vaddr = spec['vaddr']
        paddr = spec.get('paddr', vaddr)
        flags = spec.get('flags', 5)
        align = spec.get('align', 1)
        ph_offset = phoff + index * ph_size

        if elf_class == 64:
            phdr = struct.pack(
                ph_format, 1, flags, offset, vaddr, paddr,
                len(data), memsz, align)
        else:
            phdr = struct.pack(
                ph_format, 1, offset, vaddr, paddr,
                len(data), memsz, flags, align)

        image[ph_offset:ph_offset + ph_size] = phdr
        if data:
            image[offset:offset + len(data)] = data

    with open(path, 'wb') as fin:
        fin.write(image)

    return path


def parse_ihex_memory(path):
    memory = {}
    upper_address = 0
    with open(path, 'r', encoding='ascii') as fin:
        for line in fin:
            line = line.strip()
            if not line:
                continue
            record_type, address, _size, data = bincopy.unpack_ihex(line)
            if record_type == bincopy.IHEX_DATA:
                base = upper_address + address
                for offset, value in enumerate(data):
                    memory[base + offset] = value
            elif record_type == bincopy.IHEX_EXTENDED_LINEAR_ADDRESS:
                upper_address = int.from_bytes(data, 'big') << 16
            elif record_type == bincopy.IHEX_END_OF_FILE:
                break
    return memory


def apply_and_compare(plan, elf_path):
    with open(plan.json_path, encoding='utf-8') as fin:
        manifest = json.load(fin)

    hex_memory = parse_ihex_memory(plan.hex_path)
    expected = {}
    fd = os.open(elf_path, os.O_RDONLY)
    try:
        for segment in manifest['segments']:
            start = segment['vaddr']
            filesz = segment['filesz']
            memsz = segment['memsz']

            if filesz:
                data = os.pread(fd, filesz, segment['file_offset'])
                for offset, value in enumerate(data):
                    expected[start + offset] = value

            for address in range(start + filesz, start + memsz):
                expected[address] = 0
    finally:
        os.close(fd)

    # The loader applies HEX writes first and the manifest clear ranges
    # afterwards.
    actual = dict(hex_memory)
    for start, end in manifest['zero_ranges']:
        for address in range(start, end):
            actual[address] = 0

    assert actual == expected
    return manifest, hex_memory


class ELFLoadPlanFunctionalTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='elf-plan-test-')
        self.addCleanup(self.directory.cleanup)
        self.root = self.directory.name
        self.elf_path = os.path.join(self.root, 'firmware.elf')
        self.output = os.path.join(self.root, 'delivery')

    def test_bss_overlap_merge_adjacent_and_entry(self):
        text_a = bytes((i * 13 + 7) & 0xff for i in range(0x80))
        data_b = bytes((i * 29 + 3) & 0xff for i in range(0x40))
        overlap_c = bytes(range(0x20))
        overlap_d = overlap_c[8:16]

        # Program-header order is deliberately not address order.
        specs = [
            {'vaddr': 0x1000, 'data': text_a, 'memsz': 0x100, 'flags': 5},
            {'vaddr': 0x1100, 'data': data_b, 'memsz': 0x100, 'flags': 6},
            {'vaddr': 0x2000, 'data': overlap_c, 'memsz': 0x20, 'flags': 6},
            {'vaddr': 0x2008, 'data': overlap_d, 'memsz': 8, 'flags': 6},
            {'vaddr': 0x3004, 'data': b'BBBB', 'memsz': 4, 'flags': 4},
            {'vaddr': 0x3000, 'data': b'AAAA', 'memsz': 4, 'flags': 4},
            {'vaddr': 0x100000000, 'data': b'', 'memsz': 0x1000,
             'flags': 6},
        ]
        build_elf(self.elf_path, specs, entry=0x1010)

        plan = bincopy.create_elf_load_plan(
            self.elf_path, (0, 0x200000000), self.output)

        self.assertTrue(os.path.isfile(plan.json_path))
        self.assertTrue(os.path.isfile(plan.hex_path))
        self.assertEqual(plan.entry_address, 0x1010)
        self.assertEqual(plan.entry_segment_index, 0)
        self.assertEqual(plan.allowed_ranges, ((0, 0x200000000),))

        manifest, hex_memory = apply_and_compare(plan, self.elf_path)

        self.assertEqual(manifest['entry'], 0x1010)
        self.assertEqual(manifest['segments'][0]['permissions'], 'r-x')
        self.assertEqual(manifest['segments'][1]['permissions'], 'rw-')
        self.assertEqual(manifest['segments'][5]['permissions'], 'r--')
        self.assertEqual(manifest['zero_ranges'][0], [0x1080, 0x1100])
        self.assertIn([0x1140, 0x1200], manifest['zero_ranges'])
        self.assertIn([0x100000000, 0x100001000], manifest['zero_ranges'])

        adjacent = next(r for r in manifest['regions']
                        if r['start'] == 0x3000)
        self.assertEqual(adjacent['end'], 0x3008)
        self.assertEqual(set(adjacent['segment_indices']), {4, 5})
        self.assertEqual(adjacent['permissions'], 'r--')

        overlap = next(r for r in manifest['regions']
                        if r['start'] == 0x2000)
        self.assertEqual(overlap['end'], 0x2020)
        self.assertEqual(set(overlap['segment_indices']), {2, 3})

        # BSS tails and the 4 GiB-spanning pure-zero segment are not HEX
        # data records.
        self.assertFalse(any(0x1080 <= address < 0x1100
                              for address in hex_memory))
        self.assertFalse(any(0x1140 <= address < 0x1200
                              for address in hex_memory))
        self.assertFalse(any(address >= 0x100000000
                              for address in hex_memory))

        # Mapping and dict-style access are supported.
        self.assertEqual(plan['entry_address'], 0x1010)
        self.assertEqual(plan['hex_file'], plan.hex_path)
        self.assertEqual(plan.json, plan.json_path)
        self.assertEqual(plan.hex, plan.hex_path)
        self.assertEqual(plan.to_dict()['format'],
                         'bincopy-elf-load-plan')

    def test_keyword_aliases_and_elf32_big_endian(self):
        elf_path = os.path.join(self.root, 'be32.elf')
        data = b'\x00\x01\x02\x03ELF'
        build_elf(
            elf_path,
            [{'vaddr': 0x08000000, 'data': data, 'memsz': 16,
              'flags': 5, 'align': 0}],
            entry=0x08000000, elf_class=32, endian='>', machine=8)

        output = os.path.join(self.root, 'be-delivery')
        plan = bincopy.create_elf_plan(
            elf_file=elf_path,
            address_range=(0x08000000, 0x08001000),
            output_path=output)

        manifest, _ = apply_and_compare(plan, elf_path)
        self.assertEqual(manifest['elf']['class'], 1)
        self.assertEqual(manifest['elf']['endian'], 'big')
        self.assertEqual(manifest['entry_permissions'], 'r-x')


class ELFLoadPlanDiagnosticTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='elf-bad-test-')
        self.addCleanup(self.directory.cleanup)
        self.root = self.directory.name

    def assert_rejected(self, name, elf_path, patterns,
                         allowed_range=(0, 0x200000000)):
        output = os.path.join(self.root, 'delivery-' + name)
        self.assertFalse(os.path.exists(output))

        with self.assertRaises(bincopy.ELFPlanError) as context:
            bincopy.create_elf_load_plan(
                elf_path, allowed_range, output)

        message = str(context.exception)
        for pattern in patterns:
            self.assertRegex(message, pattern)
        self.assertFalse(os.path.exists(output),
                         f'output directory survived rejection: {output}')
        return message

    def test_invalid_magic_reports_file_and_offset(self):
        path = os.path.join(self.root, 'magic.elf')
        with open(path, 'wb') as fin:
            fin.write(b'not an ELF' + b'\0' * 100)
        self.assert_rejected('magic', path,
                             [r'^' + re.escape(path),
                              r'invalid ELF magic', r'offset 0x0'])

    def test_truncated_program_header_table(self):
        path = os.path.join(self.root, 'trunc-ph.elf')
        build_elf(path, [{'vaddr': 0x1000, 'data': b'abc', 'flags': 5}],
                  entry=0x1000)
        with open(path, 'r+b') as fin:
            fin.seek(56)  # e_phnum in ELF64 header.
            fin.write(struct.pack('<H', 100))

        self.assert_rejected(
            'truncated-ph', path,
            [re.escape(path), r'truncated program header table',
             r'e_phoff=0x40', r'file size=0x'])

    def test_segment_beyond_file_end_reports_segment_and_offset(self):
        path = os.path.join(self.root, 'eof.elf')
        build_elf(path, [{'vaddr': 0x1000, 'data': b'abc', 'flags': 5}],
                  entry=0x1000)
        with open(path, 'r+b') as fin:
            fin.seek(64 + 32)  # First p_filesz.
            fin.write(struct.pack('<Q', 0x1000))
            fin.seek(64 + 40)  # First p_memsz.
            fin.write(struct.pack('<Q', 0x1000))

        self.assert_rejected(
            'eof', path,
            [re.escape(path), r'PT_LOAD segment #0', r'program header #0',
             r'file offset 0x40', r'extends beyond EOF',
             r'p_offset=0x78'])

    def test_illegal_file_and_memory_sizes(self):
        path = os.path.join(self.root, 'bad-size.elf')
        build_elf(path, [{'vaddr': 0x1000, 'data': b'abc', 'memsz': 4,
                          'flags': 5}], entry=0x1000)
        with open(path, 'r+b') as fin:
            fin.seek(64 + 32)
            fin.write(struct.pack('<Q', 0x100))

        self.assert_rejected(
            'bad-size', path,
            [r'PT_LOAD segment #0', r'illegal sizes',
             r'p_filesz=0x100', r'p_memsz=0x4',
             r'first memory address 0x1000'])

    def test_overlapping_bytes_conflict_names_segments_and_first_address(self):
        path = os.path.join(self.root, 'byte-conflict.elf')
        build_elf(path, [
            {'vaddr': 0x2000, 'data': b'AAAA', 'flags': 5},
            {'vaddr': 0x2000, 'data': b'BBBB', 'flags': 5},
        ], entry=0x2000)

        self.assert_rejected(
            'byte-conflict', path,
            [re.escape(path), r'segment #0', r'segment #1',
             r'first conflicting address 0x2000',
             r'overlapping effective bytes differ'])

    def test_overlapping_permissions_conflict(self):
        path = os.path.join(self.root, 'perm-conflict.elf')
        build_elf(path, [
            {'vaddr': 0x3000, 'data': b'CCCC', 'flags': 5},
            {'vaddr': 0x3000, 'data': b'CCCC', 'flags': 6},
        ], entry=0x3000)

        self.assert_rejected(
            'perm-conflict', path,
            [r'first conflicting address 0x3000',
             r'load attributes differ', r'0x5 \(r-x\)',
             r'0x6 \(rw-\)'])

    def test_entry_in_non_executable_segment(self):
        path = os.path.join(self.root, 'noexec.elf')
        build_elf(path, [{'vaddr': 0x4000, 'data': b'CODE', 'flags': 6}],
                  entry=0x4000)
        self.assert_rejected(
            'noexec', path,
            [r'entry address 0x4000', r'PT_LOAD segment #0',
             r'permissions rw-', r'not executable'])

    def test_entry_outside_loaded_memory(self):
        path = os.path.join(self.root, 'bad-entry.elf')
        build_elf(path, [{'vaddr': 0x4000, 'data': b'CODE', 'flags': 5}],
                  entry=0x9999)
        self.assert_rejected(
            'bad-entry', path,
            [r'entry address 0x9999', r'not inside any executable'])

    def test_all_memory_must_fit_allowed_range(self):
        path = os.path.join(self.root, 'outside.elf')
        build_elf(path, [{'vaddr': 0x10000, 'data': b'CODE', 'flags': 5}],
                  entry=0x10000)
        self.assert_rejected(
            'outside-range', path,
            [r'PT_LOAD segment #0', r'memory range 0x10000\.\.0x10004',
             r'allowed range\(s\) 0x0\.\.0x2000',
             r'first address 0x10000'],
            allowed_range=(0, 0x2000))

    def test_missing_file_and_same_process_reuse(self):
        missing = os.path.join(self.root, 'missing.elf')
        self.assert_rejected('missing', missing,
                             [re.escape(missing), r'does not exist'])

        good = os.path.join(self.root, 'good.elf')
        build_elf(good, [{'vaddr': 0x1000, 'data': b'OK!', 'memsz': 16,
                          'flags': 5}], entry=0x1000)

        output = os.path.join(self.root, 'reuse-delivery')
        plan = bincopy.create_elf_load_plan(
            elf_path=good,
            allowed_range=(0x1000, 0x2000),
            output_directory=output)
        self.assertTrue(os.path.isfile(plan.json_path))
        self.assertTrue(os.path.isfile(plan.hex_path))
        manifest, _ = apply_and_compare(plan, good)
        self.assertEqual(manifest['entry'], 0x1000)


if __name__ == '__main__':
    unittest.main()
