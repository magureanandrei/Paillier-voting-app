"""Cross-check: ciphertexts made by the browser code (TypeScript) must decrypt in Python.

This is the riskiest integration point of the project. If the two implementations
disagree, every vote would be garbage, so it is tested explicitly.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from app.paillier import generate_keypair

SCRIPT = Path(__file__).parent / "ts_encrypt.mjs"

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


@pytest.fixture(scope="module")
def keys():
    return generate_keypair(1024)


def run_ts(request: dict) -> dict:
    proc = subprocess.run(
        # The flag lets Node 22.6 - 22.17 run .ts files too (it is the default from 22.18).
        ["node", "--experimental-strip-types", str(SCRIPT)],
        input=json.dumps(request),
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        if "ERR_UNKNOWN_FILE_EXTENSION" in proc.stderr or "bad option" in proc.stderr:
            pytest.skip("this Node version cannot run .ts files directly (needs 22.6+)")
        pytest.fail(f"node failed:\n{proc.stderr}")
    return json.loads(proc.stdout)


def test_typescript_ciphertexts_decrypt_in_python(keys):
    public, private = keys
    plaintexts = [0, 1, 2, 42, 10**9]
    result = run_ts(
        {
            "n": format(public.n, "x"),
            "plaintexts": plaintexts,
            "ballot": {"options": 3, "choice": 1},
            "add": [format(public.encrypt(5), "x"), format(public.encrypt(8), "x")],
        }
    )

    # 1. Plain encryption in the browser decrypts correctly in Python.
    decrypted = [private.decrypt(int(c, 16)) for c in result["encrypted"]]
    assert decrypted == plaintexts

    # 2. A browser-built one-hot ballot has the right shape.
    ballot = [private.decrypt(int(c, 16)) for c in result["ballot"]]
    assert ballot == [0, 1, 0]

    # 3. Addition done in the browser on Python ciphertexts gives the right sum.
    assert private.decrypt(int(result["added"], 16)) == 13


def test_mixed_tally_browser_ballots_added_by_python(keys):
    """Ballots encrypted in the browser, tallied by the Python server."""
    public, private = keys
    choices = [0, 0, 1, 2, 0, 1]
    ballots = []
    for choice in choices:
        result = run_ts(
            {
                "n": format(public.n, "x"),
                "plaintexts": [],
                "ballot": {"options": 3, "choice": choice},
                "add": [format(public.encrypt(0), "x")] * 2,
            }
        )
        ballots.append([int(c, 16) for c in result["ballot"]])

    totals = [public.add_many(b[i] for b in ballots) for i in range(3)]
    assert [private.decrypt(t) for t in totals] == [3, 2, 1]