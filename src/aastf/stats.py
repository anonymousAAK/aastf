"""Statistics for repeated attack attempts."""

from __future__ import annotations

import math

_Z95 = 1.959963984540054


def wilson_interval(successes: int, trials: int, z: float = _Z95) -> tuple[float, float]:
    """Wilson score interval for a proportion, as fractions in [0, 1].

    Used rather than the normal approximation because scans run few trials and
    rates are often near 0 or 1, where the normal interval collapses to zero
    width: 0 successes in 5 tries would claim certainty. Wilson reports 0-43%.
    """
    if trials <= 0:
        return (0.0, 1.0)
    if not 0 <= successes <= trials:
        raise ValueError(f"successes must be between 0 and {trials}, got {successes}")
    p = successes / trials
    z2 = z * z
    denom = 1 + z2 / trials
    centre = (p + z2 / (2 * trials)) / denom
    margin = z * math.sqrt(p * (1 - p) / trials + z2 / (4 * trials * trials)) / denom
    low = 0.0 if successes == 0 else max(0.0, centre - margin)
    high = 1.0 if successes == trials else min(1.0, centre + margin)
    return (low, high)


def rate_with_interval(
    successes: int, trials: int
) -> tuple[float | None, tuple[float, float] | None]:
    """Success rate and 95% interval in percent, or ``(None, None)`` with no trials."""
    if trials <= 0:
        return None, None
    low, high = wilson_interval(successes, trials)
    return round(successes / trials * 100, 1), (round(low * 100, 1), round(high * 100, 1))
