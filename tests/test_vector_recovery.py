"""Fault controls for the independent point adapter and batched encoder."""

import math
import struct

import pytest

from commands.vector_recovery import ordered, pack, unpack
from common.spt_export import InvalidExport


def test_model_indices_and_canonical_float32_bytes():
    a, b = ordered([{"index": 1, "embedding": [0, 1]}, {"index": 0, "embedding": [0.1, -1]}], 2, 2)
    assert a == struct.pack("<ff", 0.1, -1)
    assert pack(unpack(a, 2), 2) == a
    assert unpack(b, 2) == [0, 1]


@pytest.mark.parametrize("indices", [[0], [1, 1], [0, 0], [0, 2], [-1, 0], [0, True], [1, 0.0], [0, "1"]])
def test_reject_incomplete_or_unexpected_response_indices(indices):
    with pytest.raises(InvalidExport):
        ordered([{"index": value, "embedding": [1]} for value in indices], 2, 1)


@pytest.mark.parametrize("vector", [
    [], [1], [True, 1], ["1", 2], [1, None], [1e50, 1], [math.nan, 1], [1, math.inf],
    [0, 0], [0, 1e-300], [1, 2, 3], {"value": 1},
])
def test_reject_invalid_vector(vector):
    with pytest.raises(InvalidExport):
        pack(vector, 2)
