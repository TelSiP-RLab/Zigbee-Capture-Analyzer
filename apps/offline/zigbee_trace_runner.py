#!/usr/bin/env python3
"""zigbee_trace_runner — offline passive capture analyzer (command-line launcher).

Thin entry point: all logic lives in the shared `zbsec.engine` module. This file only
locates the package (so it runs straight from a clone) and hands off to engine.main().
"""
import os, sys

def _find_repo_root(start):
    d = os.path.abspath(start)
    while True:
        if os.path.isdir(os.path.join(d, "zbsec")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent

_root = _find_repo_root(os.path.dirname(__file__))
if _root and _root not in sys.path:
    sys.path.insert(0, _root)

try:
    from zbsec import engine
except Exception as e:
    sys.exit("could not import the shared engine 'zbsec' (%s).\n"
             "Run this from a clone of the repository, or `pip install -e .` first." % e)

if __name__ == "__main__":
    engine.main()
