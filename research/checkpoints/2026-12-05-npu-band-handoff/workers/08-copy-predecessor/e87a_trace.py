"""Static caller report. Standalone execution lives only in copy_predecessor."""
import argparse
import json
from copy_predecessor import PINS, ROLES, attest, load


def describe(role):
    image = load(role)
    return {"code_sha256": image.digest, "origin": "decoded, not executed",
            "sites": attest(image)["worker_static_only"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", choices=(*PINS, *ROLES), required=True)
    print(json.dumps(describe(parser.parse_args().image), indent=2))
