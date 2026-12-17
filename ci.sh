#!/bin/sh
# Offline synthetic CI; no external anchor is written.
set -eu
cd "$(dirname "$0")"
python3 -m compileall -q cpp tests cpp_sim_repo40.py
python3 -m unittest discover -s tests -v
python3 -m cpp live-evaluate
python3 -m cpp verify-live-store
python3 -m cpp checkpoint-proposal
python3 -m cpp simulate
