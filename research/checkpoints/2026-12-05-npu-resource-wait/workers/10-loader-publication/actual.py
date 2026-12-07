"""Host adapter for the offline, read-only W31 loader-publication audit."""

import json
import sys

from loader import EvidenceError, check as _check_loader


def check():
    """Verify the provisioned W31_CAPTURE and linked inputs; return a JSON summary."""
    return _check_loader()


if __name__ == "__main__":
    try:
        print(json.dumps(check(), sort_keys=True, allow_nan=False))
    except EvidenceError as exc:
        sys.exit(f"loader evidence not verified: {exc}")
