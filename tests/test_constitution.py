# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
import json
from pathlib import Path

import pytest

from berea_community.cli import main
from berea_community.constitution import ARTICLES, FINGERPRINT, markdown
from test_intent import fixture, commit


def test_public_text_and_offline_gate(tmp_path, capsys, no_network):
    assert len(ARTICLES) == len({a[0] for a in ARTICLES}) == 12
    assert (Path(__file__).parents[1] / "docs/CONSTITUTION.md").read_text() == markdown()
    assert main(["constitution", str(tmp_path)]) == 1
    assert "NO_DECLARED_DECISIONS" in json.loads(capsys.readouterr().out)["issues"]
    fixture(tmp_path)
    assert main(["constitution", str(tmp_path), "--require", "tests"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["constitution_sha256"] == FINGERPRINT
    assert not result["release_authoritative"] and result["behaviour"] == "UNVERIFIED"
    assert main(["constitution", str(tmp_path), "--require", "baseline"]) == 1
    assert "MISSING_BASELINE" in json.loads(capsys.readouterr().out)["issues"]
    with pytest.raises(SystemExit):
        main(["constitution", str(tmp_path), "--require", "disable-review"])


def test_changed_code_cannot_self_approve(tmp_path, capsys, no_network):
    fixture(tmp_path)
    before = commit(tmp_path)
    (tmp_path / "seats.py").write_text("seat_limit = 9\nraise RuntimeError()\n")
    assert main(["constitution", str(tmp_path), "--since", before, "--require", "baseline"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert "IMPLEMENTATION_CONFLICT" in result["issues"]
    assert result["coverage"]["tests_executed"] == 0
