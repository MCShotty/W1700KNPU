"""Offline iteration oracle for the RV32 service at 0x84009da4.

No ring selection or I/O: a call consumes a prefix of supplied observations
for one ordinary (ring 0 or 1) invocation. See README.md for the instruction
trace behind the model.
"""

from dataclasses import dataclass
from enum import Enum
from typing import List, Optional, Tuple, Union


U32_MAX = 0xFFFFFFFF


class Observation(Enum):
    """One probe's readiness and, if ready, the observed helper outcome."""

    EMPTY = "empty"                  # Descriptor not ready; no attempt.
    AVAILABLE = "available"          # Ready; replacement and handoff succeed.
    NO_ID = "no-id"                  # Ready; replacement pop returns -1.
    HANDOFF_FAILED = "handoff-failed"  # Ready; pop succeeds, handoff returns -1.


class StopReason(Enum):
    EMPTY = "empty"
    BUDGET = "budget"
    NO_ID = "no-id"
    HANDOFF_FAILED = "handoff-failed"
    TRACE_EXHAUSTED = "trace-exhausted"  # No more evidence, not a native exit.


@dataclass(frozen=True)
class Outcome:
    """Counters for the observed prefix, including the last probe if empty.

    `attempts` counts ready descriptors, even on failure; `successes` counts
    handoffs that did not take the failure path. Only successes debit budget.
    `remaining` is the final observed word (not necessarily zero at exit).
    """

    initial_remaining: int
    remaining: int
    probes: int
    attempts: int
    successes: int
    reason: StopReason

    @property
    def return_flag(self) -> Optional[int]:
        """Logical outer return on a native exit, None for an incomplete trace."""
        if self.reason is StopReason.TRACE_EXHAUSTED:
            return None
        # Every attempted descriptor contributes to a full or final batch.
        return int(self.attempts != 0)


def initial_remaining(budget_word: int) -> int:
    """Compute the initial counter for a raw RV32 a1 word (0..0xffffffff)."""
    if type(budget_word) is not int:
        raise TypeError("budget_word must be an int")
    if not 0 <= budget_word <= U32_MAX:
        raise ValueError("budget_word must be an unsigned 32-bit word")
    # Default store at 0x84009dc8; BLTU 127,a1 at 0x84009dec skips the
    # replacement store when the argument is unsigned-greater than 127.
    return 0x80 if 0x7F < budget_word else budget_word


def model_service(
    budget_word: int,
    observations: Union[List[Observation], Tuple[Observation, ...]],
) -> Outcome:
    """Read a finite list or tuple of observations in order, without changing it.

    There is no implicit EMPTY after the last observation. A native stop uses
    only the necessary prefix; any unprobed suffix is ignored.
    """
    if not isinstance(observations, (list, tuple)):
        raise TypeError("observations must be a finite list or tuple")
    initial = remaining = initial_remaining(budget_word)
    probes = attempts = successes = 0
    reason = StopReason.TRACE_EXHAUSTED
    for observation in observations:
        if not isinstance(observation, Observation):
            raise TypeError("each probed item must be an Observation")
        probes += 1
        # The signed status BGE at 0x84009e32 precedes any budget check.
        if observation is Observation.EMPTY:
            reason = StopReason.EMPTY
            break

        attempts += 1
        # Failures count as attempts but take BNE at 0x84009ed4, bypassing
        # the subtraction. In particular a failure leaves an initial 0 alone.
        if observation is Observation.NO_ID:
            reason = StopReason.NO_ID
            break
        if observation is Observation.HANDOFF_FAILED:
            reason = StopReason.HANDOFF_FAILED
            break

        successes += 1
        # 0x84009eda is XLEN-wide ADDI -1; 0x84009ede tests the new word.
        remaining = (remaining - 1) & U32_MAX
        if remaining == 0:
            reason = StopReason.BUDGET
            break

    return Outcome(initial, remaining, probes, attempts, successes, reason)
