"""Enable ``python -m permtrail`` as an alias for the ``permtrail`` console script."""

from __future__ import annotations

import sys

from permtrail.cli import main

if __name__ == "__main__":
    sys.exit(main())
