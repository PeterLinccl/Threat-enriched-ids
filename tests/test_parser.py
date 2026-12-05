import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path

from src.parser import parse_alert, tail_file


def event_line(signature="example"):
    return (
        json.dumps(
            {
                "event_type": "alert",
                "src_ip": "10.0.0.1",
                "dest_ip": "1.2.3.4",
                "alert": {
                    "signature": signature,
                    "severity": 1,
                },
            },
            ensure_ascii=False,
        ).encode("utf-8")
        + b"\n"
    )


class ParserTests(unittest.IsolatedAsyncioTestCase):
    async def test_partial_write_waits_and_preserves_split_utf8(self):
        payload = event_line("scañ")
        split = payload.index("ñ".encode("utf-8")) + 1

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "eve.json"
            path.write_bytes(payload[:split])

            stream = tail_file(
                str(path),
                True,
                poll_interval=0.001,
            )
            task = asyncio.create_task(anext(stream))

            try:
                done, _ = await asyncio.wait(
                    {task},
                    timeout=0.02,
                )
                self.assertFalse(
                    done,
                    "an unfinished JSON line was emitted",
                )

                with path.open("ab") as file:
                    file.write(payload[split:])

                line = await asyncio.wait_for(task, 1)
                self.assertEqual(
                    parse_alert(line)["signature"],
                    "scañ",
                )

            finally:
                if not task.done():
                    task.cancel()

                await asyncio.gather(
                    task,
                    return_exceptions=True,
                )
                await stream.aclose()

    @unittest.skipIf(
        os.name == "nt",
        "rename of an open file tested on Linux",
    )
    async def test_rename_rotation_reads_replacement_from_start(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "eve.json"
            path.write_bytes(event_line("before"))

            stream = tail_file(
                str(path),
                True,
                poll_interval=0.001,
            )
            task = None

            try:
                self.assertEqual(
                    parse_alert(await anext(stream))["signature"],
                    "before",
                )

                path.rename(Path(folder) / "eve.old")
                task = asyncio.create_task(anext(stream))

                done, _ = await asyncio.wait(
                    {task},
                    timeout=0.02,
                )
                self.assertFalse(done)

                path.write_bytes(event_line("after"))

                line = await asyncio.wait_for(task, 1)
                self.assertEqual(
                    parse_alert(line)["signature"],
                    "after",
                )

            finally:
                if task is not None and not task.done():
                    task.cancel()
                    await asyncio.gather(
                        task,
                        return_exceptions=True,
                    )

                await stream.aclose()

    async def test_observed_truncate_resets_position(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "eve.json"
            path.write_bytes(event_line("long " * 100))

            stream = tail_file(
                str(path),
                True,
                poll_interval=0.001,
            )

            try:
                await anext(stream)
                path.write_bytes(event_line("short"))

                line = await asyncio.wait_for(
                    anext(stream),
                    1,
                )
                self.assertEqual(
                    parse_alert(line)["signature"],
                    "short",
                )

            finally:
                await stream.aclose()

    async def test_finished_recording_accepts_final_line_without_newline(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "eve.json"
            path.write_bytes(
                event_line("one")
                + event_line("two").rstrip(b"\n")
            )

            lines = [
                line
                async for line in tail_file(
                    str(path),
                    follow=False,
                )
            ]

            self.assertEqual(
                [parse_alert(line)["signature"] for line in lines],
                ["one", "two"],
            )

    async def test_non_object_json_and_bad_alert_details_do_not_crash(self):
        self.assertIsNone(parse_alert("[]"))
        self.assertIsNone(parse_alert("broken json"))

        alert = parse_alert(
            '{"event_type":"alert","alert":null}'
        )

        self.assertIsNone(alert["severity"])
        self.assertIsNone(alert["signature"])