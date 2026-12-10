"""Minimal test stub for the argparse_addons package.

Only present so that ``import bincopy`` succeeds in environments where
the real dependency is unavailable.  Appended to the end of sys.path
by the tests, so a real installation always wins.
"""


class Integer:
    def __init__(self, minimum=None, maximum=None):
        self.minimum = minimum
        self.maximum = maximum

    def __call__(self, value):
        return int(value, 0)
