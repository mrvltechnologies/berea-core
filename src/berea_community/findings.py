# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def stable_finding_id(kind:str,source_path:str,line:int|None,rule_id:str,subject:str)->str:
    raw=json.dumps(
        {"kind":kind,"source_path":source_path,"line":line,"rule_id":rule_id,"subject":subject},
        sort_keys=True,separators=(",",":"),
    )
    return "FND-"+hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def normalize_finding(
    *,
    kind:str,
    rule_id:str,
    title:str,
    source_path:str,
    line:int|None,
    subject:str,
    evidence:dict[str,Any],
    confidence:str,
    conclusion:str="not-established",
    engine:str="berea-core",
    standards:list[str]|None=None,
    tags:list[str]|None=None,
)->dict[str,Any]:
    return {
        "finding_id":stable_finding_id(kind,source_path,line,rule_id,subject),
        "kind":kind,
        "rule_id":rule_id,
        "title":title,
        "source_path":source_path,
        "line":line,
        "subject":subject,
        "confidence":confidence,
        "security_conclusion":conclusion,
        "engine":engine,
        "standards":sorted(set(standards or [])),
        "tags":sorted(set(tags or [])),
        "evidence":evidence,
    }


def save_findings(findings:list[dict[str,Any]],path:str|Path)->Path:
    destination=Path(path)
    destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(json.dumps({"findings":findings},indent=2,sort_keys=True)+"\n",encoding="utf-8")
    return destination
