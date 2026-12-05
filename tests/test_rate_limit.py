import asyncio
import unittest
from unittest.mock import AsyncMock

from src.api_clients import ProviderHTTPError, lookup_virustotal
from src.rate_limit import ProviderCoolingDown, ProviderGate


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now

    async def sleep(self, seconds):
        self.now += seconds
        await asyncio.sleep(0)


class RateLimitTests(unittest.IsolatedAsyncioTestCase):
    async def test_concurrent_requests_are_spaced_for_one_provider(self):
        clock = FakeClock()
        gate = ProviderGate(
            "virustotal",
            16,
            clock=clock,
            sleep=clock.sleep,
        )
        started = []

        async def lookup(*args):
            started.append(clock())
            await asyncio.sleep(0)
            return {}

        await asyncio.gather(
            gate.run(lookup, None, "1.2.3.4", "TEST"),
            gate.run(lookup, None, "8.8.8.8", "TEST"),
            gate.run(lookup, None, "9.9.9.9", "TEST"),
        )

        self.assertEqual(
            started,
            [100.0, 116.0, 132.0],
        )

    async def test_429_blocks_other_ips_then_allows_later_retry(self):
        clock = FakeClock()
        gate = ProviderGate(
            "virustotal",
            0,
            clock=clock,
            sleep=clock.sleep,
        )

        lookup = AsyncMock(
            side_effect=[
                ProviderHTTPError("virustotal", 429, 120),
                {"provider": "virustotal"},
            ]
        )

        with self.assertRaises(ProviderHTTPError):
            await gate.run(
                lookup,
                None,
                "1.2.3.4",
                "TEST",
            )

        with self.assertRaises(ProviderCoolingDown):
            await gate.run(
                lookup,
                None,
                "8.8.8.8",
                "TEST",
            )

        self.assertEqual(lookup.await_count, 1)

        clock.now += 120

        await gate.run(
            lookup,
            None,
            "8.8.8.8",
            "TEST",
        )

        self.assertEqual(lookup.await_count, 2)

    async def test_ordinary_failure_does_not_start_provider_cooldown(self):
        clock = FakeClock()
        gate = ProviderGate(
            "abuseipdb",
            0,
            clock=clock,
            sleep=clock.sleep,
        )
        lookup = AsyncMock(
            side_effect=[
                RuntimeError("offline"),
                {},
            ]
        )

        with self.assertRaises(RuntimeError):
            await gate.run(
                lookup,
                None,
                "1.2.3.4",
                "TEST",
            )

        await gate.run(
            lookup,
            None,
            "1.2.3.4",
            "TEST",
        )

        self.assertEqual(lookup.await_count, 2)

    async def test_api_client_preserves_429_retry_after(self):
        class Response:
            status = 429
            headers = {"Retry-After": "120"}

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        class Session:
            def get(self, *args, **kwargs):
                return Response()

        with self.assertRaises(ProviderHTTPError) as caught:
            await lookup_virustotal(
                Session(),
                "1.2.3.4",
                "TEST",
            )

        self.assertEqual(caught.exception.status, 429)
        self.assertEqual(
            caught.exception.retry_after_seconds,
            120,
        )