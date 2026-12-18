#!/bin/sh
cd "$(dirname "$0")" || exit
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt || exit
echo "Open http://127.0.0.1:8502"
exec .venv/bin/python app.py
