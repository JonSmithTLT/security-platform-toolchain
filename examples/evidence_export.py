"""Write a two-part export from a fictional weather station, using only local data."""

import argparse
from pathlib import Path

from common.spt_export import run_cli
from common.write_export import write_export


def sample():
    header = {
        "contract": "spt.export/1-draft",
        "job_id": "station-sample",
        "producer": {"id": "station-reader", "version": "1.0"},
        "profile": "weather.v1",
        "source": {"id": "station/north", "revision": "reading-17", "declared_release": None},
        "coverage": {
            "state": "complete",
            "expected": {"weather.reading": 1, "weather.label": 1, "weather.alert": 0},
            "omissions": [],
        },
    }
    reading = {
        "record_id": "water-temperature",
        "record_type": "weather.reading",
        "text": "Water temperature 8 °C",
        "basis": "verbatim",
        "data": {"temperature_c": 8},
    }
    label = {
        "record_id": "wind-direction",
        "record_type": "weather.label",
        "text": "Wind from the north",
        "basis": "derived",
        "method": "compass-labels/v1",
    }
    return header, [(reading, reading["text"].encode("utf-8")), (label, b"direction=N")]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    raise SystemExit(run_cli(write_export, args.target, *sample(), rows_per_part=1))
