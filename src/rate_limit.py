import asyncio
import time

from .api_clients import ProviderHTTPError


class ProviderCoolingDown(RuntimeError):
    """A lookup was skipped locally; no HTTP request was made."""

    def __init__(self, provider, remaining):
        super().__init__(
            f"{provider} cooldown: {remaining:.1f}s remaining"
        )
        self.provider = provider


class ProviderGate:
    """Space requests and share a provider's 429 cooldown across all IPs."""

    def __init__(
        self,
        provider,
        min_interval,
        *,
        clock=None,
        sleep=None,
    ):
        self.provider = provider
        self.min_interval = min_interval
        self.clock = clock or time.monotonic
        self.sleep = sleep or asyncio.sleep

        self.next_request_at = 0.0
        self.blocked_until = 0.0
        self.fallback_cooldown = 60.0
        self.lock = asyncio.Lock()

    def cooldown_remaining(self):
        return max(
            0.0,
            self.blocked_until - self.clock(),
        )

    async def run(self, lookup, session, ip, api_key):
        async with self.lock:
            remaining = self.cooldown_remaining()

            if remaining > 0:
                raise ProviderCoolingDown(
                    self.provider,
                    remaining,
                )

            delay = max(
                0.0,
                self.next_request_at - self.clock(),
            )

            if delay:
                await self.sleep(delay)

            self.next_request_at = (
                self.clock() + self.min_interval
            )

            try:
                result = await lookup(
                    session,
                    ip,
                    api_key,
                )

            except ProviderHTTPError as error:
                if error.status == 429:
                    cooldown = max(
                        self.fallback_cooldown,
                        error.retry_after_seconds or 0.0,
                    )

                    self.blocked_until = (
                        self.clock() + cooldown
                    )

                    self.fallback_cooldown = min(
                        self.fallback_cooldown * 2,
                        3600.0,
                    )

                raise

            else:
                self.fallback_cooldown = 60.0
                return result