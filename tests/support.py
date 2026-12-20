"""Shared helpers for the iocforge test suite."""

import os
import subprocess
import sys
from pathlib import Path

from iocforge.engine import extract_text

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


def run_cli(*args, stdin=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "iocforge", *args],
        cwd=ROOT,
        env=env,
        input=stdin,
        capture_output=True,
        text=True,
    )


def ids(findings):
    return [finding.rule_id for finding in findings]


def triples(result):
    return [(ind.type, ind.value, ind.count) for ind in result.indicators]


def url_findings(url):
    result = extract_text(url)
    return [f for f in result.findings if f.indicator_type == "url"]
