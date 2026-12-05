import ast
import asyncio
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import AsyncMock, patch

import src.main as app
from src.api_clients import ProviderHTTPError
from src.cache import ReputationCache
from src.rate_limit import ProviderGate


PUBLIC_ALERT = {
    "timestamp": "2025-01-01T12:00:00",
    "event_type": "alert",
    "src_ip": "1.2.3.4",
    "dest_ip": "10.0.0.5",
    "alert": {
        "signature": "test alert",
        "severity": 2,
    },
}

ABUSE = {
    "provider": "abuseipdb",
    "ip": "1.2.3.4",
    "abuse_confidence_score": 42,
}

VT = {
    "provider": "virustotal",
    "ip": "1.2.3.4",
    "malicious": 2,
    "suspicious": 0,
}


class PipelineTests(unittest.IsolatedAsyncioTestCase):
    async def run_pipeline(
        self,
        events,
        *,
        source=None,
        abuse_effect=None,
        vt_effect=None,
        extra_args=(),
        use_file=False,
    ):
        async def sample_lines(path, from_start, *, follow=True):
            for event in events:
                yield json.dumps(event)

        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            db_path = str(folder / "cache.sqlite3")
            log_path = folder / "assessments.jsonl"
            input_path = folder / "eve.json"

            input_path.write_text(
                "\n".join(json.dumps(event) for event in events),
                encoding="utf-8",
            )

            output = io.StringIO()
            original_tail = app.tail_file

            with (
                patch.object(
                    app,
                    "tail_file",
                    original_tail if use_file else (source or sample_lines),
                ),
                patch.object(
                    app,
                    "ReputationCache",
                    side_effect=lambda: ReputationCache(db_path),
                ),
                patch.object(app, "load_dotenv"),
                patch.object(
                    app,
                    "ProviderGate",
                    side_effect=lambda name, **kwargs: ProviderGate(
                        name,
                        min_interval=0,
                    ),
                ),
                patch.object(
                    app,
                    "lookup_abuseipdb",
                    new_callable=AsyncMock,
                ) as abuse,
                patch.object(
                    app,
                    "lookup_virustotal",
                    new_callable=AsyncMock,
                ) as vt,
                patch.dict(
                    os.environ,
                    {
                        "ABUSEIPDB_API_KEY": "TEST_KEY",
                        "VIRUSTOTAL_API_KEY": "TEST_KEY",
                    },
                    clear=True,
                ),
                patch.object(
                    sys,
                    "argv",
                    [
                        "main",
                        "--once",
                        "--log",
                        str(input_path),
                        "--assessment-log",
                        str(log_path),
                        *extra_args,
                    ],
                ),
                redirect_stdout(output),
            ):
                abuse.return_value = ABUSE
                vt.return_value = VT
                abuse.side_effect = abuse_effect
                vt.side_effect = vt_effect

                await asyncio.wait_for(app.main(), timeout=3)

            records = (
                [
                    json.loads(line)
                    for line in log_path.read_text().splitlines()
                ]
                if log_path.exists()
                else []
            )

            summary_line = [
                line
                for line in output.getvalue().splitlines()
                if "METRICS:" in line
            ][-1]

            summary = ast.literal_eval(
                summary_line.split("METRICS:", 1)[1].strip()
            )

            cache = ReputationCache(db_path)
            try:
                cached = {
                    provider: cache.get("1.2.3.4", provider)
                    for provider in ("abuseipdb", "virustotal")
                }
            finally:
                cache.close()

            return (
                output.getvalue(),
                records,
                summary,
                abuse,
                vt,
                cached,
            )

    async def test_failed_provider_retries_without_repeating_success(self):
        output, records, metrics, abuse, vt, cached = (
            await self.run_pipeline(
                [PUBLIC_ALERT, PUBLIC_ALERT],
                vt_effect=[
                    RuntimeError("simulated failure"),
                    VT,
                ],
            )
        )

        self.assertEqual(abuse.await_count, 1)
        self.assertEqual(vt.await_count, 2)
        self.assertIn("LOOKUP FAILED", output)
        self.assertEqual(metrics["cache_hits"], 1)
        self.assertEqual(metrics["cache_misses"], 3)
        self.assertEqual(metrics["api_successes"], 2)
        self.assertEqual(metrics["api_failures"], 1)
        self.assertIsNotNone(cached["abuseipdb"])
        self.assertIsNotNone(cached["virustotal"])
        self.assertEqual(
            [record["reputation_status"] for record in records],
            ["partial", "complete"],
        )

    async def test_internal_only_alert_is_scored_logged_without_api(self):
        event = {
            **PUBLIC_ALERT,
            "src_ip": "10.0.0.1",
            "dest_ip": "192.168.1.20",
            "alert": {
                "signature": "private alert",
                "severity": 1,
            },
        }

        _, records, metrics, abuse, vt, _ = (
            await self.run_pipeline([event])
        )

        self.assertEqual(abuse.await_count + vt.await_count, 0)
        self.assertEqual(metrics["alerts"], 1)
        self.assertEqual(metrics["filtered_ips"], 2)
        self.assertEqual(len(records), 1)
        self.assertIsNone(records[0]["ip"])
        self.assertEqual(records[0]["assessment_scope"], "alert")
        self.assertEqual(records[0]["score"], 40)
        self.assertEqual(
            records[0]["reputation_status"],
            "unavailable",
        )
        self.assertIn("severity-only", records[0]["reason"])

    async def test_429_is_counted_once_then_locally_deferred(self):
        _, records, metrics, abuse, vt, _ = (
            await self.run_pipeline(
                [PUBLIC_ALERT, PUBLIC_ALERT],
                vt_effect=ProviderHTTPError(
                    "virustotal",
                    429,
                    120,
                ),
            )
        )

        self.assertEqual(abuse.await_count, 1)
        self.assertEqual(vt.await_count, 1)
        self.assertEqual(metrics["api_failures"], 1)
        self.assertEqual(metrics["rate_limited_skips"], 1)
        self.assertEqual(
            [record["reputation_status"] for record in records],
            ["partial", "partial"],
        )

    async def test_reader_progresses_while_api_is_waiting(self):
        lookup_started = asyncio.Event()
        second_read = asyncio.Event()

        async def source(path, from_start, *, follow=True):
            yield json.dumps(PUBLIC_ALERT)
            await lookup_started.wait()
            yield json.dumps(PUBLIC_ALERT)
            second_read.set()

        async def slow_abuse(*args):
            lookup_started.set()
            await asyncio.wait_for(second_read.wait(), 1)
            return ABUSE

        _, records, metrics, abuse, _, _ = (
            await self.run_pipeline(
                [PUBLIC_ALERT, PUBLIC_ALERT],
                source=source,
                abuse_effect=slow_abuse,
                extra_args=("--queue-size", "1"),
            )
        )

        self.assertTrue(second_read.is_set())
        self.assertEqual(abuse.await_count, 1)
        self.assertEqual(metrics["api_failures"], 0)
        self.assertEqual(len(records), 2)
        self.assertLessEqual(metrics["max_queue_depth"], 1)

    async def test_once_drains_real_file_and_exits(self):
        _, records, metrics, _, _, _ = (
            await self.run_pipeline(
                [PUBLIC_ALERT, PUBLIC_ALERT],
                use_file=True,
            )
        )

        self.assertEqual(len(records), 2)
        self.assertEqual(metrics["alerts"], 2)
        self.assertTrue(
            all(
                record["reputation_status"] == "complete"
                for record in records
            )
        )

    async def test_dry_run_counts_duplicates_without_api_or_assessments(self):
        _, records, metrics, abuse, vt, _ = (
            await self.run_pipeline(
                [PUBLIC_ALERT, PUBLIC_ALERT],
                extra_args=("--dry-run",),
            )
        )

        self.assertEqual(abuse.await_count + vt.await_count, 0)
        self.assertEqual(records, [])
        self.assertEqual(metrics["duplicate_lookups"], 2)
        self.assertEqual(metrics["cache_misses"], 4)


if __name__ == "__main__":
    unittest.main()