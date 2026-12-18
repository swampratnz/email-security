import json
import random

import pytest

from phishcheck import analyze
from phishcheck.cli import main

from conftest import FIXTURES, fixture_bytes


def test_random_bytes_never_crash():
    rng = random.Random(1234)
    seeds = [fixture_bytes(p.name) for p in FIXTURES.iterdir()]
    for _ in range(2000):
        base = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 40)):
            op = rng.random()
            pos = rng.randrange(len(base) or 1)
            if op < 0.4 and base:
                base[pos] = rng.randrange(256)
            elif op < 0.7:
                base[pos:pos] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
            elif base:
                del base[pos : pos + rng.randint(1, 20)]
        report = analyze(bytes(base))
        report.to_dict()
        report.to_text()
        # The safety net turns a crashed check into a finding; in tests that's still a bug.
        assert "internal.check_failed" not in {f.id for f in report.findings}, report.to_dict()


@pytest.mark.parametrize("raw", [b"", b"\n\n", b"not an email at all", "From: ünïcode <a@b.c>\n\nhi".encode()])
def test_degenerate_input(raw):
    analyze(raw).to_text()


def test_cli_text(capsys):
    assert main([str(FIXTURES / "phish_paypal_homoglyph.eml")]) == 0
    assert "HIGH RISK" in capsys.readouterr().out


def test_cli_json_and_exit_code(capsys):
    code = main(["--json", "--exit-code", str(FIXTURES / "legit_personal.eml"), str(FIXTURES / "injection_hidden.eml")])
    data = json.loads(capsys.readouterr().out)
    assert code == 20
    assert [d["verdict"]["level"] for d in data] == ["no_red_flags_found", "high_risk"]


def test_cli_missing_file(capsys):
    assert main(["/nonexistent.eml"]) == 2
