"""Tests for offline UF2 validation, decoding and flash plan generation."""

import json
import os
import re
import struct
import tempfile
import unittest
from io import StringIO
from unittest.mock import patch

import bincopy


FAMILY_ID = 0x12345678
OTHER_FAMILY_ID = 0x9ABCDEF0
FAMILY_FLAG = bincopy.UF2_FLAG_FAMILY_ID_PRESENT
SECTOR_SIZE = bincopy.FLASH_SECTOR_SIZE


def make_uf2_block(number,
                   total,
                   address,
                   payload,
                   family_id=FAMILY_ID,
                   flags=FAMILY_FLAG,
                   declared_payload_size=None,
                   bad_start_magic=False,
                   bad_end_magic=False):
    block = bytearray(bincopy.UF2_BLOCK_SIZE)

    start0 = 0xDEADBEEF if bad_start_magic else bincopy.UF2_MAGIC_START0
    start1 = 0xDEADBEEF if bad_start_magic else bincopy.UF2_MAGIC_START1
    struct.pack_into('<II', block, 0, start0, start1)

    payload_size = (len(payload) if declared_payload_size is None
                    else declared_payload_size)
    struct.pack_into('<6I', block, 8,
                     flags,
                     address,
                     payload_size,
                     number,
                     total,
                     family_id)

    copied = payload[:min(len(payload), bincopy.UF2_DATA_SIZE)]
    block[bincopy.UF2_HEADER_SIZE:
          bincopy.UF2_HEADER_SIZE + len(copied)] = copied

    end_magic = 0xDEADBEEF if bad_end_magic else bincopy.UF2_MAGIC_END
    struct.pack_into('<I', block, bincopy.UF2_BLOCK_SIZE - 4, end_magic)
    return bytes(block)


def write_uf2(path, blocks):
    with open(path, 'wb') as fin:
        for block in blocks:
            fin.write(block)
    return path


def parse_ihex(path):
    memory = {}
    upper_address = 0
    checks = []

    with open(path, 'r', encoding='ascii') as fin:
        for line in fin:
            line = line.strip()
            if not line:
                continue

            record_type, address, size, data = bincopy.unpack_ihex(line)
            checks.append(line)

            if record_type == bincopy.IHEX_DATA:
                base = upper_address + address
                for offset, value in enumerate(data):
                    memory[base + offset] = value
            elif record_type == bincopy.IHEX_EXTENDED_LINEAR_ADDRESS:
                upper_address = int.from_bytes(data, 'big') << 16
            elif record_type == bincopy.IHEX_END_OF_FILE:
                break

    return memory, checks


def read_target_payloads(path, family_id=FAMILY_ID):
    return list(bincopy.read_uf2_blocks(path, family_id=family_id))


class UF2ImportEntryTest(unittest.TestCase):
    def test_single_legal_block_is_imported_by_binfile(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'single.uf2')
            payload = bytes(range(256))
            write_uf2(path, [make_uf2_block(0, 1, 0x1000, payload)])

            binfile = bincopy.BinFile(path)
            segments = list(binfile.segments)

            self.assertEqual(len(segments), 1)
            self.assertEqual(segments[0].minimum_address, 0x1000)
            self.assertEqual(bytes(segments[0].data), payload)
            self.assertEqual(binfile.minimum_address, 0x1000)
            self.assertEqual(binfile.maximum_address, 0x1100)
            self.assertEqual(binfile[0x1000], 0x00)
            self.assertEqual(binfile[0x10FF], 0xFF)

            blocks = bincopy.read_uf2_blocks(path)
            self.assertEqual(len(blocks), 1)
            self.assertEqual(blocks[0].address, 0x1000)
            self.assertEqual(blocks[0].payload, payload)


class UF2StructuralValidationTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = os.path.join(self.directory.name, 'bad.uf2')

    def assert_error_location(self, blocks, expected_block):
        write_uf2(self.path, blocks)
        with self.assertRaises(bincopy.UF2FormatError) as context:
            list(bincopy.iter_uf2_blocks(self.path))

        message = str(context.exception)
        self.assertIn(self.path, message)
        self.assertIn(f'block #{expected_block}', message)
        return message

    def test_bad_start_magic_reports_file_and_block(self):
        block = make_uf2_block(0, 1, 0x1000, b'\x00', bad_start_magic=True)
        self.assert_error_location([block], 0)

    def test_bad_end_magic_reports_file_and_block(self):
        block = make_uf2_block(0, 1, 0x1000, b'\x00', bad_end_magic=True)
        self.assert_error_location([block], 0)

    def test_truncated_block_reports_next_block_position(self):
        good = make_uf2_block(0, 1, 0x1000, b'\x00')
        with open(self.path, 'wb') as fin:
            fin.write(good)
            fin.write(b'partial')

        with self.assertRaisesRegex(
                bincopy.UF2FormatError,
                re.escape(self.path) + r'.*block #1.*truncated'):
            list(bincopy.iter_uf2_blocks(self.path))

    def test_payload_length_out_of_bounds(self):
        block = make_uf2_block(0, 1, 0x1000, b'',
                               declared_payload_size=bincopy.UF2_DATA_SIZE + 1)
        self.assert_error_location([block], 0)

    def test_non_target_family_block_is_structurally_validated(self):
        update = os.path.join(self.directory.name, 'update.uf2')
        readback = os.path.join(self.directory.name, 'readback.uf2')

        bad_other = make_uf2_block(
            0, 1, 0x7000, b'x', family_id=OTHER_FAMILY_ID,
            bad_start_magic=True)
        write_uf2(update, [bad_other])
        write_uf2(readback, [make_uf2_block(0, 1, 0x1000, b'\xff' * 256)])

        output = os.path.join(self.directory.name, 'delivery')
        with self.assertRaisesRegex(
                bincopy.UF2FormatError,
                re.escape(update) + r'.*block #0'):
            bincopy.create_uf2_flash_plan(
                update, readback, FAMILY_ID, (0x1000, 0x2000), output)

        self.assertFalse(os.path.exists(output))


class UF2FamilyAndSequenceTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.update = os.path.join(self.directory.name, 'update.uf2')
        self.readback = os.path.join(self.directory.name, 'readback.uf2')
        self.output = os.path.join(self.directory.name, 'delivery')

    def test_shuffled_duplicates_other_family_and_independent_numbering(self):
        update_0 = bytearray(b'\xff' * 256)
        update_0[0] = 0x00
        update_1 = bytearray(b'\xff' * 256)
        update_1[0] = 0x00

        target_blocks = [
            make_uf2_block(0, 2, 0x1000, bytes(update_0)),
            make_uf2_block(1, 2, 0x2000, bytes(update_1)),
        ]
        duplicate = make_uf2_block(1, 2, 0x2000, bytes(update_1))
        other_family = make_uf2_block(
            0, 2, 0x70000000, b'OTHER' * 50, family_id=OTHER_FAMILY_ID)

        # Deliberately shuffled, with a resent identical block and a
        # different family reusing block number zero.
        write_uf2(self.update, [
            target_blocks[1],
            other_family,
            target_blocks[0],
            duplicate,
        ])

        readback_0 = b'\xff' * 256
        readback_1 = b'\xff' * 256
        readback_2 = b'\xAA'
        write_uf2(self.readback, [
            make_uf2_block(2, 3, 0x2100, readback_2),
            make_uf2_block(0, 3, 0x1000, readback_0),
            make_uf2_block(1, 3, 0x2000, readback_1),
        ])

        plan = bincopy.create_uf2_flash_plan(
            self.update, self.readback, FAMILY_ID,
            (0x1000, 0x3000), self.output)

        self.assertEqual(plan.erase_sectors, [])
        with open(plan.json_path, encoding='utf-8') as fin:
            self.assertEqual(json.load(fin), [])

        memory, _ = parse_ihex(plan.hex_path)
        self.assertEqual(memory, {0x1000: 0x00, 0x2000: 0x00})
        self.assertTrue(os.path.isfile(plan.hex_path))

    def test_missing_block_names_file_and_number_and_process_reuses(self):
        write_uf2(self.update, [
            make_uf2_block(1, 3, 0x1000 + 256, b'\x00' * 256),
            make_uf2_block(0, 3, 0x1000, b'\x00' * 256),
        ])
        write_uf2(self.readback, [
            make_uf2_block(0, 1, 0x1000, b'\xff' * 256)
        ])

        with self.assertRaisesRegex(
                bincopy.UF2ValidationError,
                re.escape(self.update) + r'.*missing.*block numbers: 2'):
            bincopy.create_uf2_flash_plan(
                self.update, self.readback, FAMILY_ID,
                (0x1000, 0x2000), self.output)

        self.assertFalse(os.path.exists(self.output))

        # The same process can immediately accept another request.
        good_output = os.path.join(self.directory.name, 'good-delivery')
        good_update = os.path.join(self.directory.name, 'good-update.uf2')
        good_readback = os.path.join(self.directory.name, 'good-readback.uf2')
        write_uf2(good_update, [
            make_uf2_block(0, 1, 0x1000, b'\xff' * 256)])
        write_uf2(good_readback, [
            make_uf2_block(0, 1, 0x1000, b'\xff' * 256)])

        plan = bincopy.create_uf2_flash_plan(
            good_update, good_readback, FAMILY_ID,
            (0x1000, 0x2000), good_output)
        self.assertEqual(plan.erase_sectors, [])
        self.assertTrue(os.path.exists(plan.json_path))
        self.assertTrue(os.path.exists(plan.hex_path))

    def test_duplicate_same_number_address_conflict(self):
        write_uf2(self.update, [
            make_uf2_block(0, 2, 0x1000, b'\xAA' * 2),
            make_uf2_block(0, 2, 0x1004, b'\xBB' * 2),
            make_uf2_block(1, 2, 0x2000, b'\x00'),
        ])
        write_uf2(self.readback, [
            make_uf2_block(0, 2, 0x1000, b'\xff' * 4),
            make_uf2_block(1, 2, 0x2000, b'\xff'),
        ])

        with self.assertRaisesRegex(
                bincopy.UF2ValidationError,
                r'duplicate block number 0.*conflicting location'):
            bincopy.create_uf2_flash_plan(
                self.update, self.readback, FAMILY_ID,
                (0x1000, 0x3000), self.output)
        self.assertFalse(os.path.exists(self.output))

    def test_declared_total_count_must_be_consistent(self):
        write_uf2(self.update, [
            make_uf2_block(0, 2, 0x1000, b'\x00' * 256),
            make_uf2_block(1, 3, 0x2000, b'\x00' * 256),
        ])
        write_uf2(self.readback, [
            make_uf2_block(0, 1, 0x1000, b'\xff' * 256)
        ])

        with self.assertRaisesRegex(
                bincopy.UF2ValidationError,
                re.escape(self.update) + r'.*different total block counts'):
            bincopy.create_uf2_flash_plan(
                self.update, self.readback, FAMILY_ID,
                (0x1000, 0x3000), self.output)
        self.assertFalse(os.path.exists(self.output))

    def test_duplicate_same_number_payload_conflict(self):
        write_uf2(self.update, [
            make_uf2_block(0, 2, 0x1000, b'\xAA' * 256),
            make_uf2_block(0, 2, 0x1000, b'\xBB' * 256),
            make_uf2_block(1, 2, 0x2000, b'\x00'),
        ])
        write_uf2(self.readback, [
            make_uf2_block(0, 2, 0x1000, b'\xff' * 256),
            make_uf2_block(1, 2, 0x2000, b'\xff'),
        ])

        with self.assertRaisesRegex(
                bincopy.UF2ValidationError,
                r'duplicate block number 0.*different payloads'):
            bincopy.create_uf2_flash_plan(
                self.update, self.readback, FAMILY_ID,
                (0x1000, 0x3000), self.output)
        self.assertFalse(os.path.exists(self.output))

    def test_overlapping_blocks_must_have_consistent_bytes(self):
        workdir = tempfile.mkdtemp(dir=self.directory.name)
        path = os.path.join(self.directory.name, 'overlap.uf2')
        write_uf2(path, [
            make_uf2_block(0, 2, 0x1000, b'\xAA\xBB'),
            make_uf2_block(1, 2, 0x1001, b'\xCC'),
        ])

        with self.assertRaisesRegex(
                bincopy.UF2ValidationError,
                r'address 0x00001001.*block number 1'):
            bincopy._prepare_uf2_source(
                path, FAMILY_ID, ((0x1000, 0x2000),), workdir, 'test')

        # Identical overlap is accepted and merged.
        consistent = os.path.join(self.directory.name, 'consistent.uf2')
        write_uf2(consistent, [
            make_uf2_block(0, 2, 0x1000, b'\xAA\xBB'),
            make_uf2_block(1, 2, 0x1001, b'\xBB'),
        ])
        image = bincopy._prepare_uf2_source(
            consistent, FAMILY_ID, ((0x1000, 0x2000),), workdir, 'ok')
        with open(image.data_path, 'rb') as fin:
            sector = fin.read(SECTOR_SIZE)
        self.assertEqual(sector[0x1000 - 0x1000], 0xAA)
        self.assertEqual(sector[1], 0xBB)


class WritableRangeTest(unittest.TestCase):
    def test_data_must_be_inside_range_and_range_aligned(self):
        with tempfile.TemporaryDirectory() as directory:
            update = os.path.join(directory, 'update.uf2')
            readback = os.path.join(directory, 'readback.uf2')
            output = os.path.join(directory, 'out')

            write_uf2(update, [
                make_uf2_block(0, 1, 0x3000, b'\x00' * 256)])
            write_uf2(readback, [
                make_uf2_block(0, 1, 0x3000, b'\xff' * 256)])

            with self.assertRaisesRegex(bincopy.UF2ValidationError,
                                        r'0x00003000\.\.0x00003100'):
                bincopy.create_uf2_flash_plan(
                    update, readback, FAMILY_ID, (0x1000, 0x3000), output)
            self.assertFalse(os.path.exists(output))

            with self.assertRaises(bincopy.UF2PlanError):
                bincopy.parse_writable_ranges((0x1000, 0x2FFF))


class FlashPlanSemanticsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.update = os.path.join(self.directory.name, 'update.uf2')
        self.readback = os.path.join(self.directory.name, 'readback.uf2')
        self.output = os.path.join(self.directory.name, 'delivery')
        self.range = (0x1000, 0x3000)

    def test_erase_only_when_zero_to_one_and_preserve_calibration(self):
        update_sector_0 = bytearray(b'\xA5' * 256)
        update_sector_0[0] = 0xFF  # Current readback has 0x00 here.
        update_sector_1 = bytearray(b'\xFF' * 256)
        update_sector_1[0] = 0x00  # Legal 1 -> 0 change.

        write_uf2(self.update, [
            make_uf2_block(0, 2, 0x1000, bytes(update_sector_0)),
            make_uf2_block(1, 2, 0x2000, bytes(update_sector_1)),
        ])

        readback_blocks = []
        for index in range(16):
            payload = bytearray(b'\xFF' * 256)
            if index == 0:
                payload[0] = 0x00  # Requires erase at sector 0x1000.
            if index == 4:
                payload[0] = 0x5A  # Calibration at 0x1400.
            readback_blocks.append(
                make_uf2_block(index, 17, 0x1000 + index * 256,
                               bytes(payload)))
        readback_blocks.append(
            make_uf2_block(16, 17, 0x2000, b'\xFF' * 256))
        readback_order = [16, 0, 15, 4, 2, 9, 7, 13, 1, 11, 3, 8, 5, 14, 6, 12, 10]
        write_uf2(self.readback, [readback_blocks[i] for i in readback_order])

        plan = bincopy.create_uf2_flash_plan(
            self.update, self.readback, FAMILY_ID, self.range, self.output)

        self.assertEqual(plan.erase_sectors, [0x1000])
        with open(plan.json_path, encoding='utf-8') as fin:
            self.assertEqual(json.load(fin), [0x1000])

        memory, _ = parse_ihex(plan.hex_path)
        self.assertEqual(len(memory), 257)
        self.assertTrue(all(value == 0xA5
                            for address, value in memory.items()
                            if 0x1001 <= address <= 0x10FF))
        self.assertEqual(memory[0x1400], 0x5A)
        self.assertEqual(memory[0x2000], 0x00)
        self.assertNotIn(0x1000, memory)  # Target FF after erase is omitted.

        # Apply erase + HEX to an image initialized from readback and
        # verify the complete merged final image.
        device = bytearray(b'\xFF' * (self.range[1] - self.range[0]))
        for block in read_target_payloads(self.readback):
            offset = block.address - self.range[0]
            device[offset:offset + block.payload_size] = block.payload

        for sector in plan.erase_sectors:
            offset = sector - self.range[0]
            device[offset:offset + SECTOR_SIZE] = b'\xFF' * SECTOR_SIZE

        for address, value in memory.items():
            device[address - self.range[0]] = value

        expected = bytearray(b'\xFF' * len(device))
        for block in read_target_payloads(self.readback):
            offset = block.address - self.range[0]
            expected[offset:offset + block.payload_size] = block.payload
        for block in read_target_payloads(self.update):
            offset = block.address - self.range[0]
            expected[offset:offset + block.payload_size] = block.payload

        self.assertEqual(bytes(device), bytes(expected))

    def test_erase_sector_requires_complete_readback_and_no_delivery(self):
        write_uf2(self.update, [
            make_uf2_block(0, 1, 0x1000, b'\xFF' * 256)])
        readback_payload = bytearray(b'\xFF' * 256)
        readback_payload[0] = 0x00
        write_uf2(self.readback, [
            make_uf2_block(0, 1, 0x1000, bytes(readback_payload))])

        with self.assertRaisesRegex(
                bincopy.UF2PlanError, r'0x00001100'):
            bincopy.create_uf2_flash_plan(
                self.update, self.readback, FAMILY_ID, self.range, self.output)

        self.assertFalse(os.path.exists(self.output))

    def test_update_byte_without_readback_is_rejected(self):
        update = os.path.join(self.directory.name, 'missing-r-update.uf2')
        readback = os.path.join(self.directory.name, 'missing-r-readback.uf2')
        output = os.path.join(self.directory.name, 'missing-r-out')

        write_uf2(update, [
            make_uf2_block(0, 1, 0x2000, b'\x00' * 256)])
        write_uf2(readback, [
            make_uf2_block(0, 1, 0x2000, b'\xFF',
                           declared_payload_size=1)])

        with self.assertRaisesRegex(
                bincopy.UF2PlanError, r'0x00002001'):
            bincopy.create_uf2_flash_plan(
                update, readback, FAMILY_ID, self.range, output)

        self.assertFalse(os.path.exists(output))

    def test_cli_uf2_plan_subcommand(self):
        write_uf2(self.update, [
            make_uf2_block(0, 1, 0x1000, b'\x00' * 256)])
        write_uf2(self.readback, [
            make_uf2_block(0, 1, 0x1000, b'\xFF' * 256)])

        argv = [
            'bincopy', 'uf2-plan',
            self.update, self.readback,
            hex(FAMILY_ID),
            '0x1000:0x2000',
            self.output,
        ]

        with patch.object(os.sys, 'argv', argv), \
                patch('sys.stdout', new_callable=StringIO) as stdout:
            bincopy._main()

        result = json.loads(stdout.getvalue())
        self.assertEqual(result['erase_sectors'], [])
        self.assertTrue(os.path.isfile(result['hex_file']))
        self.assertTrue(os.path.isfile(result['json_file']))


if __name__ == '__main__':
    unittest.main()
