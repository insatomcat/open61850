# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""open61850.data: what the values of a read, a report or a GOOSE become, and back."""

from __future__ import annotations

import random
import struct
from datetime import datetime, timezone

import pytest

from open61850 import ber
from open61850.data import (
    ArrayData,
    BoolData,
    FloatData,
    MmsStringData,
    StructureData,
    TimestampData,
    decode_data_at,
    encode_data,
)


def test_mms_string_has_the_tag_of_iso_9506() -> None:
    """Data: mMSString [16]. It was written, and only read, with [15]."""
    assert encode_data(MmsStringData("\u00e9")) == bytes.fromhex("9002c3a9")
    assert decode_data_at(bytes.fromhex("9002c3a9"))[0] == MmsStringData("\u00e9")


def test_binary_time_is_written_back_as_one() -> None:
    raw = bytes.fromhex("8c06") + (3_723_004).to_bytes(4, "big") + (15_000).to_bytes(2, "big")
    value, _ = decode_data_at(raw)
    assert value == TimestampData(datetime(2025, 1, 25, 1, 2, 3, 4000, tzinfo=timezone.utc)) and value.binary
    assert encode_data(value) == raw


def _shortest(raw: bytes) -> float:
    exact = struct.unpack("!f", raw)[0]
    for digits in range(1, 10):
        candidate = float(f"{exact:.{digits}g}")
        try:
            if struct.pack("!f", candidate) == raw:
                return candidate
        except OverflowError:
            continue
    return exact


def test_float32_reads_as_its_shortest_decimal() -> None:
    rng = random.Random(3)
    raws = [struct.pack("!f", v) for v in (0.0, -0.0, 1.1, 50.0, 0.1, 1e-45, 1.1754944e-38, 3.4028235e38, 16777216.0)]
    raws += [rng.getrandbits(32).to_bytes(4, "big") for _ in range(20000)]
    raws += [struct.pack("!f", round(rng.uniform(-1000, 1000), rng.randint(0, 4))) for _ in range(5000)]
    for raw in raws:
        exact = struct.unpack("!f", raw)[0]
        if exact != exact or exact in (float("inf"), float("-inf")):
            continue
        value, _ = decode_data_at(b"\x87\x05\x08" + raw)
        assert isinstance(value, FloatData) and value.value == _shortest(raw), raw.hex()


def test_nesting_too_deep_is_a_decoding_error() -> None:
    """RecursionError went past every ``except BerError``: it ended a receive thread."""
    raw = encode_data(BoolData(True))
    for _ in range(20000):
        raw = ber.encode_tlv(0xA2, raw)
    with pytest.raises(ber.BerError, match="nested"):
        decode_data_at(raw)
    value = decode_data_at(ber.encode_tlv(0xA1, ber.encode_tlv(0xA2, encode_data(BoolData(True)))))[0]
    assert value == ArrayData([StructureData([BoolData(True)])])
