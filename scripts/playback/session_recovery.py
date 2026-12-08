"""A bounded retry budget for one playback owner; no threads or I/O."""
from dataclasses import dataclass
import math
import time


DELAYS_MS = (250, 500, 1000)


class RecoveryError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def recovery_limit(value):
    if type(value) is not int or not 0 <= value <= len(DELAYS_MS):
        raise RecoveryError("invalid_recover_attempts")
    return value


@dataclass(frozen=True, slots=True)
class PendingRecovery:
    selection: tuple
    retry: int
    delay_ms: int
    due: float


class RecoveryBudget:
    """Consume an explicit lifetime budget only when a scheduled retry starts.

    Cancellation does not start an attempt. Success never replenishes the
    budget, including when a repeated program makes a small amount of progress.
    Selection is an owner-provided immutable identity checked at dispatch.
    """

    def __init__(self, maximum=0, *, clock=time.monotonic):
        self.maximum = recovery_limit(maximum)
        if not callable(clock):
            raise RecoveryError("invalid_recovery_clock")
        self.clock, self.attempts, self.pending = clock, 0, None
        self._last_time = float("-inf")

    def _now(self):
        value = self.clock()
        if (type(value) not in (int, float) or not math.isfinite(value)
                or value < self._last_time):
            raise RecoveryError("invalid_recovery_clock")
        self._last_time = value
        return value

    def schedule(self, selection):
        if self.pending is not None or self.attempts >= self.maximum:
            return False
        delay = DELAYS_MS[self.attempts]
        due = self._now() + delay / 1000
        if not math.isfinite(due):
            raise RecoveryError("invalid_recovery_clock")
        self.pending = PendingRecovery(selection, self.attempts + 1, delay, due)
        return True

    def cancel(self):
        pending, self.pending = self.pending, None
        return pending

    def take(self):
        if self.pending is None or self._now() < self.pending.due:
            return None
        pending = self.cancel()
        self.attempts += 1
        return pending

    def metadata(self):
        pending = self.pending
        return {"max_attempts": self.maximum, "attempts": self.attempts,
                "remaining_attempts": self.maximum - self.attempts,
                "pending": None if pending is None else
                {"retry": pending.retry, "delay_ms": pending.delay_ms}}
