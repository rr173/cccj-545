"""Minimal test stub for the humanfriendly package.

Only present so that ``import bincopy`` succeeds in environments where
the real dependency is unavailable.  The sparse image view never calls
into it.  Appended to the end of sys.path by the tests, so a real
installation always wins.
"""


def format_size(num_bytes, binary=False, keep_width=False):
    return f'{num_bytes} bytes'
