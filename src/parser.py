import asyncio
import json
import os


async def tail_file(
    path: str,
    from_start: bool = False,
    *,
    follow: bool = True,
    poll_interval: float = 0.2,
):
    """Read complete JSON lines; follow appends and basic log rotation."""
    # Binary reads preserve UTF-8 characters split across separate writes.
    file = open(path, "rb")
    pending = b""

    if not from_start and follow:
        file.seek(0, os.SEEK_END)

    try:
        while True:
            line = file.readline()

            if line:
                pending += line

                if pending.endswith(b"\n"):
                    yield pending.decode(
                        "utf-8", errors="ignore"
                    ).rstrip("\r\n")
                    pending = b""

                continue

            if not follow:
                # A finished recording may end without a newline.
                if pending:
                    yield pending.decode(
                        "utf-8", errors="ignore"
                    ).rstrip("\r\n")
                return

            try:
                path_stat = os.stat(path)
            except FileNotFoundError:
                # The replacement file may appear shortly after rotation.
                await asyncio.sleep(poll_interval)
                continue

            open_stat = os.fstat(file.fileno())

            if (path_stat.st_dev, path_stat.st_ino) != (
                open_stat.st_dev,
                open_stat.st_ino,
            ):
                try:
                    replacement = open(path, "rb")
                except FileNotFoundError:
                    await asyncio.sleep(poll_interval)
                    continue

                file.close()
                file = replacement
                pending = b""

            elif path_stat.st_size < file.tell():
                # The current file was truncated.
                file.seek(0)
                pending = b""

            await asyncio.sleep(poll_interval)

    finally:
        file.close()


def parse_alert(line: str):
    """Extract alert fields and skip malformed or non-alert events."""
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return None

    if not isinstance(event, dict) or event.get("event_type") != "alert":
        return None

    details = event.get("alert")
    if not isinstance(details, dict):
        details = {}

    severity = details.get("severity")
    if type(severity) is not int:
        severity = None

    return {
        "timestamp": event.get("timestamp"),
        "src_ip": event.get("src_ip"),
        "dest_ip": event.get("dest_ip"),
        "signature": details.get("signature"),
        "severity": severity,
    }