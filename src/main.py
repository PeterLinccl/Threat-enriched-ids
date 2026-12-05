import argparse
import asyncio
import os
from time import perf_counter

import aiohttp
from dotenv import load_dotenv

from .api_clients import lookup_abuseipdb, lookup_virustotal
from .cache import ReputationCache
from .dedup import RecentIPTracker
from .event_log import write_assessment
from .ip_filter import get_public_ip
from .metrics import Metrics
from .parser import parse_alert, tail_file
from .rate_limit import ProviderCoolingDown, ProviderGate
from .scoring_pipeline import score_threat


async def produce_alerts(lines, queue, metrics):
    """Read independently of API work, pausing when the queue is full."""
    try:
        count = 0

        async for line in lines:
            alert = parse_alert(line)

            if alert is not None:
                await queue.put((alert, perf_counter()))
                metrics.max_queue_depth = max(
                    metrics.max_queue_depth,
                    queue.qsize(),
                )

            count += 1
            if count % 128 == 0:
                # Regular-file reads otherwise may not yield while
                # the queue still has room.
                await asyncio.sleep(0)

    finally:
        await lines.aclose()

    # Signal normal EOF so the consumer can finish and exit.
    await queue.put(None)


async def process_alert(
    alert,
    *,
    args,
    session,
    cache,
    tracker,
    gates,
    api_keys,
    lookup_functions,
    metrics,
):
    print(f"ALERT src={alert['src_ip']} sig={alert['signature']}")

    candidate_ips = []

    for field in ("src_ip", "dest_ip"):
        value = alert.get(field)
        ip = get_public_ip(value)

        if ip and ip not in candidate_ips:
            candidate_ips.append(ip)
        elif ip is None and value is not None:
            metrics.filtered_ips += 1

    # Store descriptions first; create coroutines only when gathering.
    jobs = []

    for ip in candidate_ips:
        for provider in lookup_functions:
            if cache.get(ip, provider) is not None:
                metrics.cache_hits += 1
                print(f"  CACHE HIT: {ip} / {provider}")
                continue

            metrics.cache_misses += 1
            print(f"  CACHE MISS: {ip} / {provider}")
            key = (ip, provider)

            if args.dry_run:
                if tracker.should_lookup(key):
                    print(f"  NEW lookup needed: {ip} / {provider}")
                else:
                    metrics.duplicate_lookups += 1
                    print(f"  DUPLICATE lookup: {ip} / {provider}")
                continue

            if not api_keys[provider]:
                print(f"  SKIPPED: missing {provider} API key")
                continue

            remaining = gates[provider].cooldown_remaining()

            if remaining > 0:
                metrics.rate_limited_skips += 1
                print(
                    f"  DEFERRED: {ip} / {provider} "
                    f"(provider cooldown: {remaining:.1f}s)"
                )
                continue

            if not tracker.should_lookup(key):
                metrics.duplicate_lookups += 1
                print(f"  DUPLICATE lookup: {ip} / {provider}")
                continue

            jobs.append((ip, provider))

    if jobs:
        results = await asyncio.gather(
            *(
                gates[provider].run(
                    lookup_functions[provider],
                    session,
                    ip,
                    api_keys[provider],
                )
                for ip, provider in jobs
            ),
            return_exceptions=True,
        )

        for (ip, provider), result in zip(jobs, results):
            if isinstance(result, BaseException):
                tracker.forget((ip, provider))

                if isinstance(result, asyncio.CancelledError):
                    raise result

                if isinstance(result, ProviderCoolingDown):
                    metrics.rate_limited_skips += 1
                    print(f"  DEFERRED: {ip} / {provider} ({result})")
                else:
                    metrics.api_failures += 1
                    print(f"  LOOKUP FAILED: {ip} / {provider} ({result})")

            else:
                cache.put(ip, provider, result)
                metrics.api_successes += 1
                print(f"  LOOKUP OK: {ip} / {provider} {result}")

    if args.dry_run:
        return

    # Preserve an assessment even when neither IP is public.
    for ip in candidate_ips or [None]:
        assessment = score_threat(
            alert["severity"],
            cache.get(ip, "abuseipdb") if ip is not None else None,
            cache.get(ip, "virustotal") if ip is not None else None,
        )

        if ip is None:
            assessment["reason"] += (
                "; no public IP, severity-only assessment"
            )

        label = ip if ip is not None else "no public IP"

        print(
            f"  THREAT: {label} / {assessment['priority']} "
            f"(score={assessment['score']}, "
            f"reputation={assessment['reputation_status']})"
        )
        print(f"  REASON: {assessment['reason']}")

        write_assessment(
            alert,
            ip,
            assessment,
            args.assessment_log,
        )


async def consume_alerts(queue, metrics, **context):
    while True:
        item = await queue.get()

        try:
            if item is None:
                return

            alert, queued_at = item
            started = perf_counter()
            queue_wait = started - queued_at

            await process_alert(
                alert,
                metrics=metrics,
                **context,
            )

            metrics.record_alert(
                perf_counter() - started,
                queue_wait,
            )
            print(f"  METRICS: {metrics.summary()}")

        finally:
            queue.task_done()


def positive_int(value):
    result = int(value)

    if result < 1:
        raise argparse.ArgumentTypeError("must be at least 1")

    return result


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", default="tests/sample_eve.json")
    parser.add_argument("--from-start", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--once",
        action="store_true",
        help="read an existing recording from the beginning and exit",
    )
    parser.add_argument(
        "--queue-size",
        type=positive_int,
        default=1000,
    )
    parser.add_argument(
        "--assessment-log",
        default="logs/assessments.jsonl",
    )
    args = parser.parse_args()

    load_dotenv()

    api_keys = {
        "abuseipdb": os.getenv("ABUSEIPDB_API_KEY"),
        "virustotal": os.getenv("VIRUSTOTAL_API_KEY"),
    }

    lookup_functions = {
        "abuseipdb": lookup_abuseipdb,
        "virustotal": lookup_virustotal,
    }

    # These limits apply to this process only.
    gates = {
        "abuseipdb": ProviderGate(
            "abuseipdb",
            min_interval=1.0,
        ),
        "virustotal": ProviderGate(
            "virustotal",
            min_interval=16.0,
        ),
    }

    metrics = Metrics()
    queue = asyncio.Queue(maxsize=args.queue_size)
    tracker = RecentIPTracker(window_seconds=60)
    cache = ReputationCache()

    try:
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=10)
        ) as session:
            lines = tail_file(
                args.log,
                args.from_start or args.once,
                follow=not args.once,
            )

            async with asyncio.TaskGroup() as group:
                group.create_task(
                    produce_alerts(lines, queue, metrics)
                )

                group.create_task(
                    consume_alerts(
                        queue,
                        metrics,
                        args=args,
                        session=session,
                        cache=cache,
                        tracker=tracker,
                        gates=gates,
                        api_keys=api_keys,
                        lookup_functions=lookup_functions,
                    )
                )

    finally:
        cache.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass