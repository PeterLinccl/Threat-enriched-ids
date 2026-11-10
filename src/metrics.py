class Metrics:
    """Track pipeline activity during one program run."""

    def __init__(self):
        self.alerts = 0
        self.filtered_ips = 0
        self.duplicate_lookups = 0
        self.cache_hits = 0
        self.cache_misses = 0
        self.api_successes = 0
        self.api_failures = 0
        self.total_processing_seconds = 0.0

    def record_alert(self, processing_seconds):
        self.alerts += 1
        self.total_processing_seconds += processing_seconds

    def summary(self):
        cache_lookups = self.cache_hits + self.cache_misses

        return {
            "alerts": self.alerts,
            "filtered_ips": self.filtered_ips,
            "duplicate_lookups": self.duplicate_lookups,
            "cache_hits": self.cache_hits,
            "cache_misses": self.cache_misses,
            "cache_hit_rate_percent": (
                round(self.cache_hits / cache_lookups * 100, 1)
                if cache_lookups
                else None
            ),
            "api_successes": self.api_successes,
            "api_failures": self.api_failures,
            "average_processing_ms": (
                round(self.total_processing_seconds / self.alerts * 1000, 2)
                if self.alerts
                else None
            ),
        }