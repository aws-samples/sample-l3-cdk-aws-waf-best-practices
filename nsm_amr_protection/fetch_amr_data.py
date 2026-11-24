"""Refresh the bundled AMR data files from WAFv2. Run manually; never at synth.

Writes ``data/<AMR name>.json`` (rule names + labels per WAF scope and version)
for :mod:`._amr_data` to read at synth. Read-only WAF calls:
ListAvailableManagedRuleGroups, ListAvailableManagedRuleGroupVersions,
DescribeManagedRuleGroup.

    # refresh every AMR already in data/
    python -m nsm_amr_protection.fetch_amr_data

    # add/refresh specific AMRs
    python -m nsm_amr_protection.fetch_amr_data \\
        AWSManagedRulesCommonRuleSet AWSManagedRulesSQLiRuleSet

    # every AWS AMR (suited to a scheduled run)
    python -m nsm_amr_protection.fetch_amr_data --all

Each file mirrors WAF for the scopes fetched: every currently available version
is described, and versions WAF no longer lists are dropped. When refreshing
(no AMRs named), an AMR WAF no longer offers in a scope is dropped from that
scope, and its file deleted once no scope remains. Files are only rewritten
when their content changes, so a scheduled run yields reviewable diffs.
"""

import argparse
import json
import sys
from typing import Optional

from ._amr_data import DATA_DIR, UNVERSIONED

_VENDOR = "AWS"
_SCOPES = ("REGIONAL", "CLOUDFRONT")


def _client(waf_scope: str, region: Optional[str]):
    import boto3  # only the script needs boto3, not synth

    # CloudFront-scoped WAF is only reachable through the us-east-1 endpoint.
    return boto3.client(
        "wafv2", region_name="us-east-1" if waf_scope == "CLOUDFRONT" else region)


def _paginate(call, key: str, **kwargs) -> tuple[list, dict]:
    items, marker, resp = [], None, {}
    while True:
        resp = call(**kwargs, Limit=100, **({"NextMarker": marker} if marker else {}))
        items.extend(resp.get(key, []))
        marker = resp.get("NextMarker")
        # The API echoes the marker back when done; stop when nothing new.
        if not marker or not resp.get(key):
            return items, resp


def _derive_namespace(labels: list[str]) -> str:
    """``awswaf:managed:aws:<group>:`` when the API omits LabelNamespace
    (Bot Control does)."""
    for label in labels:
        segments = label.split(":")
        if len(segments) > 4 and label.startswith("awswaf:managed:"):
            return ":".join(segments[:4]) + ":"
    return ""


def _describe(client, name: str, waf_scope: str, version: Optional[str]) -> dict:
    kwargs = {"VendorName": _VENDOR, "Name": name, "Scope": waf_scope}
    if version:
        kwargs["VersionName"] = version
    resp = client.describe_managed_rule_group(**kwargs)
    labels = sorted(item["Name"] for item in resp.get("AvailableLabels", []))
    return {
        "rule_names": [r["Name"] for r in resp.get("Rules", [])],
        "labels": labels,
        "label_namespace": resp.get("LabelNamespace") or _derive_namespace(labels),
    }


def _load(name: str) -> dict:
    path = DATA_DIR / f"{name}.json"
    return json.loads(path.read_text()) if path.exists() else {"name": name, "scopes": {}}


def _fetch_scope(client, name: str, waf_scope: str, versioned: bool) -> dict:
    """Every version WAF currently offers for ``name`` in ``waf_scope``."""
    if not versioned:
        print(f"  {waf_scope} {name}", file=sys.stderr)
        return {"default_version": None,
                "versions": {UNVERSIONED: _describe(client, name, waf_scope, None)}}

    available, resp = _paginate(client.list_available_managed_rule_group_versions,
                                "Versions", VendorName=_VENDOR, Name=name,
                                Scope=waf_scope)
    names = sorted(v["Name"] for v in available)
    versions = {}
    for version in names:
        print(f"  {waf_scope} {name} {version}", file=sys.stderr)
        versions[version] = _describe(client, name, waf_scope, version)
    return {"default_version": resp.get("CurrentDefaultVersion"), "versions": versions}


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("amrs", nargs="*", metavar="NAME",
                        help="AMRs to add/refresh (default: every AMR in data/)")
    parser.add_argument("--all", action="store_true", help="every AWS managed rule group")
    parser.add_argument("--scope", choices=_SCOPES, action="append",
                        help="WAF scope(s) to fetch (default: both)")
    parser.add_argument("--region", help="region for REGIONAL calls (default: boto3 default)")
    args = parser.parse_args(argv)

    requested = set(args.amrs)
    refreshing = not requested
    stored = {p.stem for p in DATA_DIR.glob("*.json")}
    if refreshing and not args.all and not stored:
        parser.error("data/ is empty; name AMRs to fetch or pass --all")

    DATA_DIR.mkdir(exist_ok=True)
    results: dict[str, dict] = {}
    for waf_scope in args.scope or _SCOPES:
        client = _client(waf_scope, args.region)
        catalog, _ = _paginate(client.list_available_managed_rule_groups,
                               "ManagedRuleGroups", Scope=waf_scope)
        versioned = {g["Name"]: g.get("VersioningSupported", False)
                     for g in catalog if g["VendorName"] == _VENDOR}
        if refreshing:
            names = set(versioned) if args.all else stored
            # Stored AMRs WAF no longer offers in this scope: drop the scope.
            for name in sorted(stored - set(versioned)):
                if results.setdefault(name, _load(name))["scopes"].pop(waf_scope, None):
                    print(f"  {waf_scope} {name}: no longer offered, removed",
                          file=sys.stderr)
        else:
            names = requested
            unknown = names - set(versioned)
            if unknown:
                raise SystemExit(
                    f"not AWS managed rule groups in {waf_scope}: {sorted(unknown)}")

        for name in sorted(names & set(versioned)):
            results.setdefault(name, _load(name))["scopes"][waf_scope] = _fetch_scope(
                client, name, waf_scope, versioned[name])

    for name, data in sorted(results.items()):
        path = DATA_DIR / f"{name}.json"
        if not data["scopes"]:
            if path.exists():
                path.unlink()
                print(f"deleted {path}", file=sys.stderr)
            continue
        data["scopes"] = dict(sorted(data["scopes"].items()))
        text = json.dumps(data, indent=2) + "\n"
        if not path.exists() or path.read_text() != text:
            path.write_text(text)
            print(f"wrote {path}", file=sys.stderr)


if __name__ == "__main__":
    main()
