"""Traffic-rate bookkeeping and threshold detection (pure Python).

RateTracker turns the cumulative counters of OpenFlow flow entries into
rates. ThresholdDetector decides when a host has been too fast for too long.
"""


class RateTracker:
    """Turns cumulative (packets, bytes) counters into per-second rates."""

    def __init__(self):
        self._last = {}  # key -> (packets, bytes, timestamp)

    def update(self, key, packets, nbytes, now, age=None):
        """Record a sample and return (packets/s, bytes/s).

        'age' is how long the flow entry has existed. It is used for the very
        first sample, and when the counters went backwards, which means the
        switch removed the entry and created a new one.
        """
        previous = self._last.get(key)
        self._last[key] = (packets, nbytes, now)
        if previous is not None:
            p_packets, p_bytes, p_time = previous
            elapsed = now - p_time
            if elapsed > 0 and packets >= p_packets and nbytes >= p_bytes:
                return ((packets - p_packets) / elapsed,
                        (nbytes - p_bytes) / elapsed)
        window = age if age and age > 0 else None
        if window is None:
            return (0.0, 0.0)
        window = max(window, 1.0)
        return (packets / window, nbytes / window)

    def prune(self, now, max_idle):
        """Forget flows that have not been reported for 'max_idle' seconds."""
        stale = [k for k, v in self._last.items() if now - v[2] > max_idle]
        for key in stale:
            del self._last[key]
        return len(stale)


class ThresholdDetector:
    """Fires when a key exceeds a rate threshold N windows in a row."""

    def __init__(self, threshold_pps, threshold_bytes_per_s, windows):
        self.configure(threshold_pps, threshold_bytes_per_s, windows)
        self._strikes = {}

    def configure(self, threshold_pps, threshold_bytes_per_s, windows):
        self.threshold_pps = threshold_pps
        self.threshold_bytes_per_s = threshold_bytes_per_s
        self.windows = max(1, int(windows))

    def observe(self, key, pps, bytes_per_s):
        """Feed one measurement. Returns True when the key must be blocked."""
        over = (pps > self.threshold_pps or
                bytes_per_s > self.threshold_bytes_per_s)
        if not over:
            self._strikes.pop(key, None)
            return False
        strikes = self._strikes.get(key, 0) + 1
        if strikes >= self.windows:
            self._strikes.pop(key, None)
            return True
        self._strikes[key] = strikes
        return False

    def forget(self, predicate):
        """Drop the strike count of every key for which predicate(key)."""
        for key in [k for k in self._strikes if predicate(k)]:
            del self._strikes[key]
