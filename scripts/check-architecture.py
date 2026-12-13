"""Check the workspace graph in docs/engineering.md, including inactive targets."""

import json
from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def graph():
    rows = {}
    for line in (ROOT / "docs/engineering.md").read_text().splitlines():
        if line.startswith("| `nett-"):
            _, package, direct, test, _ = line.split("|", 4)
            name = package.strip(" `")
            if name in rows:
                sys.exit(f"docs/engineering.md: duplicate row for {name}")
            rows[name] = tuple(
                {"nett-" + dep for dep in column.split() if dep != "—"}
                for column in (direct, test)
            )
    return rows


# These capabilities belong to a machine or the local signing tool. The Hub verifies
# updates and downloads releases. Dev dependencies exercise all roles in one process.
LOCAL_FEATURES = {
    "nett-trust": "signing",
    "nett-site": "signing",
    "nett-node": "agent",
    "nett-transport": "forwarding",
}


def duplicate_versions(package, target):
    # Counts in a single release graph. Cargo deny still reports the full workspace.
    counts = dict.fromkeys(
        [
            "base64", "blake2", "block-buffer", "crypto-common", "curve25519-dalek",
            "digest", "syn", "thiserror", "thiserror-impl", "x25519-dalek",
        ],
        2,
    )
    counts["rand_core"] = 3
    if package == "nett-cli":
        counts.update(chacha20=2, getrandom=3, rand=2)
    else:
        counts.update(getrandom=2, hashbrown=2)
    if target.startswith("x86_64-"):
        counts["cpufeatures"] = 2
    return counts


def check_release(package, target):
    # Resolve one binary at a time, just like the release workflow. A workspace
    # build unifies features and can hide a dependency on another role.
    tree = subprocess.check_output(
        [
            "cargo", "tree", "--locked", "--target", target, "-p", package,
            "--edges", "normal,build", "--prefix", "none", "--format", "{p}|{f}|",
        ],
        cwd=ROOT, text=True,
    )
    enabled = set()
    versions = {}
    for row in tree.splitlines():
        spec, features, _ = row.rsplit("|", 2)
        name, version, *_ = spec.split()
        versions.setdefault(name, set()).add(version)
        if name in LOCAL_FEATURES and LOCAL_FEATURES[name] in features.split(","):
            enabled.add(name)
        if package == "nett-hub" and name == "nett-relay":
            yield f"{target}: the Hub must build without the relay"
    reviewed = duplicate_versions(package, target)
    for name in sorted(versions.keys() | reviewed.keys()):
        count = len(versions.get(name, ()))
        limit = reviewed.get(name, 1)
        if count > limit:
            yield f"{package} ({target}): {name} resolves {count} versions, limit {limit}"
        elif limit > 1 and count < limit:
            yield f"{package} ({target}): reduce the {name} limit of {limit} (now {count})"

    expected = set(LOCAL_FEATURES) if package == "nett-cli" else set()
    for name in sorted(enabled ^ expected):
        state = "enable" if name in expected else "disable"
        yield f"{package} ({target}): {state} {name}/{LOCAL_FEATURES[name]}"


def check():
    for target in tomllib.loads((ROOT / "deny.toml").read_text())["graph"]["targets"]:
        yield from check_release("nett-cli", target)
        if "linux" in target:
            yield from check_release("nett-hub", target)

    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]
    for dep, spec in workspace["dependencies"].items():
        if (
            not isinstance(spec, dict)
            or ("path" not in spec and spec.get("default-features") is not False)
            or "default" in spec.get("features", [])
        ):
            yield f"Cargo.toml: disable default features for {dep} and name the features needed"

    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"], cwd=ROOT
        )
    )
    packages = {p["name"]: p for p in metadata["packages"]}
    expected = graph()
    for name in sorted(packages.keys() ^ expected.keys()):
        yield f"{name}: workspace and docs/engineering.md disagree on membership"

    for name, package in packages.items():
        direct, tests = set(), set()
        for dep in package["dependencies"]:
            if dep["name"] in packages:
                (tests if dep["kind"] == "dev" else direct).add(dep["name"])
        for kind, actual, allowed in zip(
            ("direct", "test only"), (direct, tests - direct), expected.get(name, ())
        ):
            if actual != allowed:
                yield (
                    f"{name} ({kind}): extra {sorted(actual - allowed)}, "
                    f"missing {sorted(allowed - actual)} against docs/engineering.md"
                )

        # Cargo metadata expands inheritance. Check the declaration itself as well.
        manifest = tomllib.loads(Path(package["manifest_path"]).read_text())
        for field in workspace["package"]:
            if manifest["package"].get(field) != {"workspace": True}:
                yield f"{name}: inherit package.{field} from the workspace"
        if manifest.get("lints") != {"workspace": True}:
            yield f"{name}: inherit workspace lints"
        for section in (manifest, *manifest.get("target", {}).values()):
            for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                for dep, spec in section.get(key, {}).items():
                    if not isinstance(spec, dict) or spec.get("workspace") is not True:
                        yield f"{name}: declare {dep} in [workspace.dependencies] and inherit it"
                    elif spec.get("default-features") or "default" in spec.get("features", []):
                        yield f"{name}: name the features needed from {dep}"


if __name__ == "__main__":
    errors = list(check())
    if errors:
        sys.exit("\n".join(errors))
