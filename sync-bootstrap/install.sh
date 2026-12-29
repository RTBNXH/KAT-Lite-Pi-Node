#!/bin/bash
set -e; cd "$(dirname "$0")"; python3 -m py_compile kat_bootstrap.py
echo "Probe: python3 $PWD/kat_bootstrap.py probe --variant all"
echo "Sync:  python3 $PWD/kat_bootstrap.py sync"
