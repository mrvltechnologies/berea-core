# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 MRVL Technologies
"""Check the exact public runtime and ship only reviewed support files."""

import ast
import sys
import tarfile
import zipfile
from hashlib import sha256
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
NAME = "berea_community-0.2.1"
MODULES = set(
    """
__init__.py
__main__.py
advisory.py
android_manifest_review.py
application_map.py
cli.py
constitution.py
explore.py
findings.py
framework_discovery.py
intent.py
intent_contract.py
investigate.py
ios_config_review.py
language_discovery.py
postgres_policy_review.py
regression.py
sarif.py
sarif_writer.py
scan.py
scan_source.py
scenario.py
sdk.py
specialist_analyzers.py
swift_source_review.py
system_graph.py
web_header_review.py
""".split()
)
SUPPORT = set(
    """
LICENSE NOTICE MANIFEST.in README.md pyproject.toml
action.yml tools/action_compare.py examples/adapter.py examples/pull-request.yml plugins/README.md
docs/CONSTITUTION.md docs/INTENT.md docs/COMMUNITY_0_2.md
tests/conftest.py
tests/test_analyzers.py
tests/test_constitution.py
tests/test_explore.py
tests/test_intent.py
tests/test_investigate.py
tests/test_public_workflows.py
tests/test_scenarios_and_cli.py
tests/test_security_boundaries.py
scenarios/README.md
scenarios/android-hardened-manifest/project/app/src/main/AndroidManifest.xml
scenarios/android-hardened-manifest/scenario.json
scenarios/android-unsafe-manifest/project/app/src/main/AndroidManifest.xml
scenarios/android-unsafe-manifest/scenario.json
scenarios/postgres-hardened/project/db/migrations/001_notes.sql
scenarios/postgres-hardened/scenario.json
scenarios/postgres-open-policy/project/db/migrations/001_notes.sql
scenarios/postgres-open-policy/scenario.json
""".split()
)
GENERATED = {"PKG-INFO", "setup.cfg"} | {
    "src/berea_community.egg-info/" + f
    for f in (
        "PKG-INFO",
        "SOURCES.txt",
        "entry_points.txt",
        "dependency_links.txt",
        "requires.txt",
        "top_level.txt",
    )
}


def require(condition, name):
    if not condition:
        raise ValueError("Unexpected or missing distribution content: " + str(name))


# Pin the reviewed public source set separately from mutable archive metadata.
RELEASE_INPUTS = "3c337d92f05a8f51f840632de2bfb95fc935876abb19c9be8bf1543abe4b3602"


def inspect(folder, *, release=False):
    wheel = folder / (NAME + "-py3-none-any.whl")
    source = folder / (NAME + ".tar.gz")
    require(set(folder.iterdir()) == {wheel, source}, "archive names")
    runtime = {"berea_community/" + f for f in MODULES}
    meta = {
        NAME + ".dist-info/" + f
        for f in (
            "licenses/LICENSE",
            "licenses/NOTICE",
            "METADATA",
            "WHEEL",
            "entry_points.txt",
            "top_level.txt",
            "RECORD",
        )
    }
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        require(
            len(names) == len(set(names)) and set(names) == runtime | meta,
            set(names) ^ (runtime | meta),
        )
        for file in runtime:
            require(archive.read(file) == (ROOT / "src" / file).read_bytes(), file)
        require(
            archive.read(NAME + ".dist-info/entry_points.txt").decode().strip()
            == "[console_scripts]\nberea-community = berea_community.cli:main",
            "CLI",
        )
    required = {"src/" + name for name in runtime} | SUPPORT
    if release:
        payload = [
            (file, sha256((ROOT / file).read_bytes()).hexdigest())
            for file in sorted(required)
        ]
        require(
            sha256(repr(payload).encode()).hexdigest() == RELEASE_INPUTS,
            "release inputs differ from the reviewed source set",
        )
    for file in runtime:
        tree = ast.parse(
            (ROOT / "src" / file).read_text(encoding="utf-8"), feature_version=(3, 11)
        )
        for stmt in ast.walk(tree):
            if isinstance(stmt, ast.Import):
                require(
                    all(
                        a.name.split(".")[0] in sys.stdlib_module_names
                        for a in stmt.names
                    ),
                    file,
                )
            elif isinstance(stmt, ast.ImportFrom):
                if stmt.level:
                    require(
                        stmt.level == 1
                        and (not stmt.module or stmt.module + ".py" in MODULES),
                        file,
                    )
                else:
                    require(stmt.module.split(".")[0] in sys.stdlib_module_names, file)
    seen = set()
    with tarfile.open(source) as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            require(
                path.parts[0] == NAME
                and ".." not in path.parts
                and (member.isdir() or member.isfile()),
                path,
            )
            if member.isdir():
                continue
            file = str(path.relative_to(NAME))
            require(file not in seen and file in required | GENERATED, file)
            seen.add(file)
            if file in required:
                require(
                    archive.extractfile(member).read() == (ROOT / file).read_bytes(),
                    file,
                )
    require(required <= seen, required - seen)
    print("Verified public source and wheel inventory. Runtime modules:", len(runtime))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument(
        "--release",
        action="store_true",
        help="Also check the reviewed release input digest",
    )
    args = parser.parse_args()
    inspect(args.folder, release=args.release)
