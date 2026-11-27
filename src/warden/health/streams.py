"""Bounded subprocess records, including carriage-return progress updates."""

import re

DELIMITER = re.compile(rb"\r\n|\r|\n")


async def records(stream, limit=100_000):
    buffer = b""
    discarding = False
    skip_lf = False
    while chunk := await stream.read(4096):
        if skip_lf and chunk.startswith(b"\n"):
            chunk = chunk[1:]
        skip_lf = False
        buffer += chunk
        while match := DELIMITER.search(buffer):
            line = buffer[:match.start()]
            separator = match[0]
            skip_lf = separator == b"\r" and match.end() == len(buffer)
            buffer = buffer[match.end():]
            if discarding:
                discarding = False
            elif len(line) > limit:
                yield None
            else:
                yield line
        if len(buffer) > limit:
            if not discarding:
                yield None
            buffer = b""
            discarding = True
    if buffer and not discarding:
        yield buffer
