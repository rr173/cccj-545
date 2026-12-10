"""Worker for the BSDIFF composition memory test.

The parent builds the two large input patches and verifies the result
outside the measured window.  This worker only runs the composition
call and reports its instantaneous peak RSS (the high-water mark of
VmRSS, which includes any temporary decompression buffers).

Protocol on stdout (text lines):

  READY <rss_kb>    before the measured call, with the current VmRSS
  DONE <peak_kb>    after the call, with the peak VmRSS seen
  ERROR <message>   if composition failed
"""

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.path.append(os.path.join(_ROOT, 'tests', 'stubs'))

import bincopy


def own_rss_kb():
    with open('/proc/self/status', 'rb') as fin:
        for line in fin:
            if line.startswith(b'VmRSS:'):
                return int(line.split()[1])

    return 0


def peak_rss_kb():
    """High-water mark of VmRSS for this process."""

    with open('/proc/self/status', 'rb') as fin:
        for line in fin:
            if line.startswith(b'VmHWM:'):
                return int(line.split()[1])

    return own_rss_kb()


def main():
    first, second, old_size, output = sys.argv[1:5]

    baseline = own_rss_kb()
    print(f'READY {baseline}', flush=True)
    sys.stdin.readline()

    try:
        bincopy.compose_bsdiff_patches(first, second, int(old_size), output)
    except bincopy.BSDiffError as error:
        print(f'ERROR {error}', flush=True)
        return 1

    print(f'DONE {peak_rss_kb()}', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
