#!/usr/bin/env bash
. rehearsal/common.sh
for at_once in 1 4 12; do for cores in half 1 all; do
    python3.12 rehearsal/example.py "$1" $at_once --cores $cores || say "example.py failed"
done; done
