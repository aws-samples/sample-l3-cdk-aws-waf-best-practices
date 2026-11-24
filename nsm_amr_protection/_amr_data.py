"""Synth-time reader for the bundled AMR data files (no AWS calls).

``data/<AMR name>.json`` is produced by ``python -m
nsm_amr_protection.fetch_amr_data``; see that module for refreshing it.
"""

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional

DATA_DIR = Path(__file__).parent / "data"
# Version key for AMRs that don't support versioning.
UNVERSIONED = "_unversioned"


@dataclass(frozen=True)
class ManagedRuleGroupInfo:
    version: Optional[str]           # resolved version; None if unversioned
    rule_names: tuple[str, ...]
    labels: tuple[str, ...]          # fully qualified label keys
    # e.g. "awswaf:managed:aws:core-rule-set:"; stripping it yields the suffix.
    label_namespace: str


@lru_cache(maxsize=None)
def _load(name: str) -> dict:
    path = DATA_DIR / f"{name}.json"
    if not path.exists():
        raise LookupError(
            f"no AMR data for {name}; run: python -m nsm_amr_protection.fetch_amr_data {name}")
    return json.loads(path.read_text())


def describe(name: str, version: Optional[str], waf_scope: str) -> ManagedRuleGroupInfo:
    """Rule names and labels for ``name`` at ``version`` (``None`` = the default
    version recorded when the data was fetched)."""
    fetch_hint = f"python -m nsm_amr_protection.fetch_amr_data {name}"
    scope_data = _load(name)["scopes"].get(waf_scope)
    if scope_data is None:
        raise LookupError(f"no {waf_scope} data for {name}; run: {fetch_hint}")
    key = version or scope_data["default_version"] or UNVERSIONED
    entry = scope_data["versions"].get(key)
    if entry is None:
        raise LookupError(
            f"no {waf_scope} data for {name} {key}: WAF doesn't offer it (retired "
            f"or not yet fetched; refresh with: {fetch_hint}). "
            f"Available: {sorted(scope_data['versions'])}")
    return ManagedRuleGroupInfo(
        version=None if key == UNVERSIONED else key,
        rule_names=tuple(entry["rule_names"]),
        labels=tuple(entry["labels"]),
        label_namespace=entry["label_namespace"],
    )


def label_namespace(name: str) -> str:
    """The AMR's label namespace (e.g. ``awswaf:managed:aws:sql-database:``) from
    any stored scope/version that records one; ``""`` if none does."""
    for scope_data in _load(name)["scopes"].values():
        for entry in scope_data["versions"].values():
            if entry["label_namespace"]:
                return entry["label_namespace"]
    return ""
