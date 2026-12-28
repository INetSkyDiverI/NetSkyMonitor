#!/usr/bin/env sh
set -eu
python3 -m venv .venv
. .venv/bin/activate
pip install -r dashboard/requirements.txt
python dashboard/app.py
