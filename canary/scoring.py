"""Threat score used by the dashboard gauge.

The score combines five bounded signals so a single noisy source cannot pin the
gauge by itself. Each term is capped before summing, and the total is clamped to
100. The formula is documented in the README and covered by unit tests.
"""

from __future__ import annotations

from dataclasses import dataclass

LOW_THRESHOLD = 20
ELEVATED_THRESHOLD = 45
HIGH_THRESHOLD = 70
MAX_SCORE = 100


@dataclass(frozen=True)
class ThreatInputs:
    """Signals that feed the threat score."""

    active_events: int
    suppressed_events: int
    distinct_tokens: int
    distinct_fingerprints: int
    tarpit_hits: int

    def clamped(self) -> ThreatInputs:
        return ThreatInputs(
            active_events=max(0, self.active_events),
            suppressed_events=max(0, self.suppressed_events),
            distinct_tokens=max(0, self.distinct_tokens),
            distinct_fingerprints=max(0, self.distinct_fingerprints),
            tarpit_hits=max(0, self.tarpit_hits),
        )


def threat_score(inputs: ThreatInputs) -> int:
    """Compute the 0-100 threat score."""
    signals = inputs.clamped()
    points = (
        min(signals.active_events, 15) * 3.0
        + min(signals.distinct_tokens, 5) * 5.0
        + min(signals.distinct_fingerprints, 10) * 2.0
        + min(signals.tarpit_hits, 50) * 0.2
        + min(signals.suppressed_events, 20) * 0.25
    )
    return int(round(min(points, float(MAX_SCORE))))


def threat_level(score: int) -> str:
    """Bucket a score into low, elevated, high or critical."""
    if score < LOW_THRESHOLD:
        return "low"
    if score < ELEVATED_THRESHOLD:
        return "elevated"
    if score < HIGH_THRESHOLD:
        return "high"
    return "critical"
