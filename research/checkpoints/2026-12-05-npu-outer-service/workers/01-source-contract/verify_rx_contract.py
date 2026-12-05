"""Compatibility entry point for the W24 contract in w24_contract.py.

Both module names use the same checks and return the report described in
README.md. This module does not keep a separate ELF reader or verifier.
"""
from w24_contract import ContractError, actual_inputs, main, verify

__all__ = ["ContractError", "actual_inputs", "verify", "verify_stream"]


def verify_stream(stream, **kwargs) -> dict:
    """Verify the contents of a seekable binary stream, starting at byte zero.

    Keyword arguments are those of verify(). The stream remains open.
    """
    stream.seek(0)
    return verify(stream.read(), **kwargs)


if __name__ == "__main__":
    raise SystemExit(main())
