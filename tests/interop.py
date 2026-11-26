"""Run from the repository root with SlipLib 0.7.1 and Node.js installed."""

import json
import random
import subprocess
import sys
from importlib.metadata import version

from sliplib import Driver, config


def check(cli, payloads, leading):
    with config.use_leading_end_byte(leading):
        encoder = Driver()
    capture = bytearray()
    expected = []
    for payload in payloads:
        start = len(capture) + int(leading)
        capture.extend(encoder.send(payload))
        expected.append({"type": "frame", "offset": str(start),
                         "length": len(payload), "hex": payload.hex()})
    expected.append({"type": "summary", "frames": str(len(payloads)), "errors": "0"})
    run = subprocess.run(["node", cli, "--jsonl", "-"], input=capture,
                         capture_output=True, check=True, timeout=30)
    actual = [json.loads(line) for line in run.stdout.splitlines()]
    if len(actual) != len(expected):
        raise AssertionError(f"{len(actual)} records, expected {len(expected)}")
    for index, (record, reference) in enumerate(zip(actual, expected)):
        if record != reference:
            raise AssertionError(f"leading={leading}, record {index}: {record} != {reference}")


if __name__ == "__main__":
    if version("sliplib") != "0.7.1":
        raise SystemExit("Install sliplib==0.7.1 for the reference encoder")
    rng = random.Random(1055)
    payloads = [bytes(range(256)), bytes([192, 219]) * 503, bytes([0]), bytes([255])]
    for _ in range(128):
        payloads.append(rng.randbytes(rng.randint(1, 1006)))
    for leading in (False, True):
        check(sys.argv[1], payloads, leading)
    print(f"SlipLib 0.7.1 interoperability passed: {len(payloads)} payloads x 2 framing modes")
