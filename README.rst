About
=====

Mangling of various file formats that conveys binary information
(Motorola S-Record, Intel HEX, TI-TXT, Verilog VMEM, ELF and binary
files).

Project homepage: https://github.com/eerimoq/bincopy

Documentation: https://bincopy.readthedocs.io

Installation
============

.. code-block:: python

    pip install bincopy

Example usage
=============

Scripting
---------

A basic example converting from Intel HEX to Intel HEX, SREC, binary,
array and hexdump formats:

.. code-block:: pycon

    >>> import bincopy
    >>> f = bincopy.BinFile("tests/files/in.hex")
    >>> print(f.as_ihex())
    :20010000214601360121470136007EFE09D219012146017E17C20001FF5F16002148011979
    :20012000194E79234623965778239EDA3F01B2CA3F0156702B5E712B722B7321460134219F
    :00000001FF

    >>> print(f.as_srec())
    S32500000100214601360121470136007EFE09D219012146017E17C20001FF5F16002148011973
    S32500000120194E79234623965778239EDA3F01B2CA3F0156702B5E712B722B73214601342199
    S5030002FA

    >>> print(f.as_ti_txt())
    @0100
    21 46 01 36 01 21 47 01 36 00 7E FE 09 D2 19 01
    21 46 01 7E 17 C2 00 01 FF 5F 16 00 21 48 01 19
    19 4E 79 23 46 23 96 57 78 23 9E DA 3F 01 B2 CA
    3F 01 56 70 2B 5E 71 2B 72 2B 73 21 46 01 34 21
    q

    >>> print(f.as_verilog_vmem())
    @00000100 21 46 01 36 01 21 47 01 36 00 7E FE 09 D2 19 01 21 46 01 7E 17 C2 00 01 FF 5F 16 00 21 48 01 19
    @00000120 19 4E 79 23 46 23 96 57 78 23 9E DA 3F 01 B2 CA 3F 01 56 70 2B 5E 71 2B 72 2B 73 21 46 01 34 21

    >>> f.as_binary()
    bytearray(b'!F\x016\x01!G\x016\x00~\xfe\t\xd2\x19\x01!F\x01~\x17\xc2\x00\x01
    \xff_\x16\x00!H\x01\x19\x19Ny#F#\x96Wx#\x9e\xda?\x01\xb2\xca?\x01Vp+^q+r+s!
    F\x014!')
    >>> list(f.segments)
    [Segment(address=256, data=bytearray(b'!F\x016\x01!G\x016\x00~\xfe\t\xd2\x19\x01
    !F\x01~\x17\xc2\x00\x01\xff_\x16\x00!H\x01\x19\x19Ny#F#\x96Wx#\x9e\xda?\x01
    \xb2\xca?\x01Vp+^q+r+s!F\x014!'))]
    >>> f.minimum_address
    256
    >>> f.maximum_address
    320
    >>> len(f)
    64
    >>> f[f.minimum_address]
    33
    >>> f[f.minimum_address:f.minimum_address + 1]
    bytearray(b'!')

See the `test suite`_ for additional examples.

UF2 validation and repair plans
-------------------------------

``BinFile`` auto-detects UF2 files and imports ordinary direct-flash data
blocks at their 32-bit target addresses:

.. code-block:: pycon

    >>> import bincopy
    >>> board = bincopy.BinFile("CURRENT.UF2")
    >>> list(board.segments)
    [Segment(address=0x1000, data=bytearray(b'...'))]

For a repair station, ``create_uf2_flash_plan()`` validates a supplier
update and a board readback against one board family, checks block numbering
and overlapping bytes, and produces a delivery directory containing an
``erase_sectors.json`` list and a standard Intel HEX file (default names
``erase_sectors.json`` and ``program.hex``):

.. code-block:: python

    import bincopy

    plan = bincopy.create_uf2_flash_plan(
        update_file="supplier-update.uf2",
        readback_file="board-readback.uf2",
        family_id=0x12345678,
        writable_range=(0x08000000, 0x08400000),  # 4 KiB-aligned [start, end)
        output_directory="delivery",
    )

    print(plan.erase_sectors)
    print(plan.json_path)
    print(plan.hex_path)

The planner erases a 4 KiB sector only when an update byte needs a ``0`` to
``1`` transition; such a sector requires a complete readback.  Non-erased
sectors contain only legal ``1`` to ``0`` changed bytes, while erased sectors
are written back with all target non-``0xFF`` bytes, including unchanged
calibration data from the readback.  Invalid files and semantic conflicts
raise ``bincopy.UF2Error`` subclasses, name the source file and block or
address, and leave no delivery directory behind.

The same operation is available on the command line:

.. code-block:: text

   $ bincopy uf2-plan supplier-update.uf2 board-readback.uf2 \
       0x12345678 0x08000000:0x08400000 delivery

Use ``bincopy uf2-validate file.uf2 --family-id 0x12345678`` to stream and
inspect UF2 blocks without creating a plan.

ELF load plans
--------------

For a field bootloader, ``create_elf_load_plan()`` validates all ``PT_LOAD``
program headers, file ranges, virtual/memory ranges, the entry point and the
caller-supplied allowed address range.  It streams the ELF file and writes a
standard Intel HEX file containing only the bytes present in each
``p_filesz`` interval.  The part of a segment from ``p_vaddr + p_filesz`` to
``p_vaddr + p_memsz`` is represented as a JSON zero-fill range and is never
expanded into HEX records, so multi-GiB sparse address spans remain cheap.

.. code-block:: python

    import bincopy

    plan = bincopy.create_elf_load_plan(
        elf_path="supplier-firmware.elf",
        allowed_range=(0x00000000, 0x200000000),  # [start, end)
        output_directory="elf-delivery",
    )

    print(plan.entry_address)
    print(plan.json_path)
    print(plan.hex_path)
    for segment in plan.segments:
        print(segment["segment_index"],
              hex(segment["vaddr"]),
              hex(segment["memsz"]),
              segment["permissions"])
    print(plan.zero_ranges)

The manifest (default ``elf_load_plan.json``) contains the entry address,
per-PT_LOAD file and memory ranges, raw flags and ``rwx`` permissions,
file-backed write ranges, zero-fill ranges, merged adjacent/consistent
regions and ordered loader operations.  Overlapping segments are merged only
when their effective bytes and load flags are identical; a conflict raises
``bincopy.ELFValidationError`` and names both segment numbers and the first
conflicting address.  Truncated headers/tables, EOF-crossing file ranges,
``p_filesz > p_memsz``, an entry outside an executable load range or an
out-of-range memory interval raise an ``bincopy.ELFError`` subclass with the
file and header/segment/offset or address.  No output directory is created or
left partially populated after a rejected request, and the same process can
immediately generate another plan.

The same operation is available on the command line:

.. code-block:: text

   $ bincopy elf-plan supplier-firmware.elf 0x0:0x200000000 elf-delivery

Command line tool
-----------------

The info subcommand
^^^^^^^^^^^^^^^^^^^

Print general information about given binary format file(s).

.. code-block:: text

   $ bincopy info tests/files/in.hex
   File:                    tests/files/in.hex
   Data ranges:

       0x00000100 - 0x00000140 (64 bytes)

   Data ratio:              100.0 %
   Layout:

       0x100                                                      0x140
       ================================================================

The convert subcommand
^^^^^^^^^^^^^^^^^^^^^^

Convert file(s) from one format to another.

.. code-block:: text

   $ bincopy convert -i ihex -o srec tests/files/in.hex -
   S32500000100214601360121470136007EFE09D219012146017E17C20001FF5F16002148011973
   S32500000120194E79234623965778239EDA3F01B2CA3F0156702B5E712B722B73214601342199
   S5030002FA
   $ bincopy convert -i binary -o hexdump tests/files/in.hex -
   00000000  3a 32 30 30 31 30 30 30  30 32 31 34 36 30 31 33  |:200100002146013|
   00000010  36 30 31 32 31 34 37 30  31 33 36 30 30 37 45 46  |60121470136007EF|
   00000020  45 30 39 44 32 31 39 30  31 32 31 34 36 30 31 37  |E09D219012146017|
   00000030  45 31 37 43 32 30 30 30  31 46 46 35 46 31 36 30  |E17C20001FF5F160|
   00000040  30 32 31 34 38 30 31 31  39 37 39 0a 3a 32 30 30  |02148011979.:200|
   00000050  31 32 30 30 30 31 39 34  45 37 39 32 33 34 36 32  |12000194E7923462|
   00000060  33 39 36 35 37 37 38 32  33 39 45 44 41 33 46 30  |3965778239EDA3F0|
   00000070  31 42 32 43 41 33 46 30  31 35 36 37 30 32 42 35  |1B2CA3F0156702B5|
   00000080  45 37 31 32 42 37 32 32  42 37 33 32 31 34 36 30  |E712B722B7321460|
   00000090  31 33 34 32 31 39 46 0a  3a 30 30 30 30 30 30 30  |134219F.:0000000|
   000000a0  31 46 46 0a                                       |1FF.            |

Concatenate two or more files.

.. code-block:: text

   $ bincopy convert -o srec tests/files/in.s19 tests/files/convert.s19 -
   S00F000068656C6C6F202020202000003C
   S325000000007C0802A6900100049421FFF07C6C1B787C8C23783C600000386300004BFFFFE5F2
   S32500000020398000007D83637880010014382100107C0803A64E80002048656C6C6F20776F13
   S30B00000040726C642E0A003A
   S32500000100214601360121470136007EFE09D219012146017E17C20001FF5F16002148011973
   S32500000120194E79234623965778239EDA3F01B2CA3F0156702B5E712B722B73214601342199
   S5030005F7
   S70500000000FA

The pretty subcommand
^^^^^^^^^^^^^^^^^^^^^

Easy to read Motorola S-Record, Intel HEX and TI TXT files with the
pretty subcommand.

.. image:: https://github.com/eerimoq/bincopy/raw/master/docs/pretty-s19.png

.. image:: https://github.com/eerimoq/bincopy/raw/master/docs/pretty-hex.png

.. image:: https://github.com/eerimoq/bincopy/raw/master/docs/pretty-ti-txt.png

The fill subcommand
^^^^^^^^^^^^^^^^^^^

Fill empty space between segments. Use ``--max-words`` to only fill
gaps smaller than given size.

.. code-block:: text

   $ bincopy info tests/files/in_exclude_2_4.s19 | grep byte
       0x00000000 - 0x00000002 (2 bytes)
       0x00000004 - 0x00000046 (66 bytes)
   $ bincopy fill tests/files/in_exclude_2_4.s19 filled.s19
   $ bincopy info filled.s19 | grep byte
       0x00000000 - 0x00000046 (70 bytes)

Inspecting multi-volume Android sparse images
---------------------------------------------

``SparseImageSet`` opens a set of Android sparse v1.0 files that all
describe the same partition (each starting at logical offset zero) as
one read-only view.  Bytes are read from the volumes on demand, so
arbitrarily large partitions can be inspected with a small memory
footprint.  Opening validates every volume in full: structure, chunk
sizes and counts, CRC32 chunks and non-zero header image checksums
(each volume's DONT_CARE areas counted as zero bytes), and that
overlapping contents provided by more than one volume are identical.

.. code-block:: pycon

    >>> import bincopy
    >>> with bincopy.SparseImageSet(['system_a.sparse',
    ...                              'system_b.sparse']) as image:
    ...     image.logical_size
    ...     for segment in image.read(0x100000, 64):
    ...         segment.offset, segment.length, segment.data
    ...
    8589934592
    (1048576, 32, b'\x00\x01...actual bytes...')
    (1048608, 32, None)

Each returned segment either carries the covered bytes or is marked as
a hole (``data`` is ``None``) where no volume provides bytes.  Reads
may start at any byte offset and have any length; ranges outside the
partition are clipped.

Composing chained BSDIFF40 patches
----------------------------------

When a device runs version A and a supplier delivers A -> B and
B -> C BSDIFF40 patches, ``compose_bsdiff_patches()`` writes a single
standard A -> C patch.  Only the two input patch paths and the byte
length of the local A image are needed; the first patch declares the
intermediate B length and the second patch declares the final C length:

.. code-block:: pycon

    >>> import bincopy
    >>> result = bincopy.compose_bsdiff_patches('a-to-b.bsdiff',
    ...                                         'b-to-c.bsdiff',
    ...                                         128 * 1024 * 1024,
    ...                                         'a-to-c.bsdiff')
    >>> result.new_size
    134217728

The result is the output path string, with ``old_size``,
``middle_size``, ``new_size`` and ``control_record_count`` attributes.
Applying the composed patch to any A of the given length with a
standard ``bspatch`` yields exactly the bytes produced by applying both
input patches in order, including the BSDIFF rule that old image
positions outside the image read as zero bytes.

Both patches are validated completely before anything is written:
magic number, signed lengths, section boundaries, that each of the
three sections is one complete valid bzip2 stream, and every control
record (non-negative diff and extra lengths, target bounds, and that
the diff and extra data are consumed exactly).  A malformed patch
raises a ``BSDiffError`` naming the patch file and the failing section
or control record, sections the second patch never reads are checked
too, and no output file is left behind.  The callers' process can
compose another pair immediately afterwards.

Decompressed payloads are streamed through temporary files rather than
held in memory, so composing large chained updates keeps the memory
footprint bounded even when the diff and extra data compress poorly.

The same operation is available on the command line:

.. code-block:: text

    $ bincopy bsdiff-compose a-to-b.bsdiff b-to-c.bsdiff 134217728 a-to-c.bsdiff

Contributing
============

#. Fork the repository.

#. Install prerequisites.

   .. code-block:: text

      pip install -r requirements.txt

#. Implement the new feature or bug fix.

#. Implement test case(s) to ensure that future changes do not break
   legacy.

#. Run the tests.

   .. code-block:: text

      make test

#. Create a pull request.

Similar projects
================

These projects provides features similar to bincopy:

- `SRecord`_ (``srec_cat`` and ``srec_info``)

- `IntelHex`_ (Python IntelHex library)

- `objutils`_ (Process HEX files in Python)

- `BincopySharp`_ (C# library inspired by bincopy)

.. _test suite: https://github.com/eerimoq/bincopy/blob/master/tests/test_bincopy.py

.. _SRecord: http://srecord.sourceforge.net/

.. _IntelHex: https://github.com/python-intelhex/intelhex

.. _objutils: https://github.com/christoph2/objutils

.. _BincopySharp: https://github.com/alf-tg/BincopySharp
