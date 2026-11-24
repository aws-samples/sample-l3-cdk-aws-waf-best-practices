"""The AWS managed rule (AMR) constructs of the recommended NSM design:

    priority   construct                  guide item
    100        AmrsInCount                AMRs-in-Count
    9500       AmrBlockWithExceptions     AMR block with exceptions

Count constructs run every AMR rule in Count, so AMRs only add labels. Block
constructs vend, per AMR with ``block_labels``, a WAF rule group with one rule
per matched label -- ``(AMR label) AND NOT (exception:<suffix>) -> Block`` --
so an ``ApplicationExceptions`` policy in between (200-9499) can except a
request by adding the exception label.

One list of ``AmrSpec`` feeds both. AMRs deploy to the construct's scopes
together in the first 4-slot block; an AMR with its own ``tags`` (e.g.
``{"sql-database": "true"}`` for a use-case AMR) or ``prod_scopes`` /
``dev_scopes`` gets its own 4-slot block after it (``priority + 4*(1 + i)``,
in the order given, so adding one at the end never renumbers the others;
put a ``None`` in the list to hold a block open for an AMR added later).

``AmrProtection`` creates both from one list of AMR specs.

AMR rule names and labels come from the bundled ``data/*.json`` files (no AWS
calls at synth); refresh them with ``python -m nsm_amr_protection.fetch_amr_data``.
"""

from dataclasses import dataclass
from typing import Mapping, Optional, Sequence, Union

from aws_cdk import RemovalPolicy
from aws_cdk import aws_networksecuritymanager as nsm
from constructs import Construct

from . import _amr_data
from ._base import NsmPolicyConstruct, sanitize, visibility

_LABEL_NAME_MAX = 128

ScopeInput = Union[nsm.CfnScope, str]


def _version_slug(version: Optional[str]) -> str:
    return (version or "unversioned").replace(".", "_")


def _label_suffix(label: str, namespace: str) -> str:
    if namespace and label.startswith(namespace):
        return label[len(namespace):] or label.rsplit(":", 1)[-1]
    return label.rsplit(":", 1)[-1]


def _suffix_matches(suffix: str, pattern: str) -> bool:
    """Equal, or ends with ``:<pattern>`` (component-aligned, so "high" matches
    "...:creation:high" but not "veryhigh")."""
    return suffix == pattern or suffix.endswith(":" + pattern)


def exception_label(suffix: str, prefix: str = "exception") -> str:
    """Label that excepts a request from the block rule for AMR label suffix
    ``suffix``. One namespace + one name keeps it within WAF's 5-namespace /
    128-char limits and free of reserved words."""
    return f"{prefix}:{suffix.replace(':', '_')[:_LABEL_NAME_MAX]}"


@dataclass(frozen=True)
class AmrSpec:
    """One AWS managed rule group.

    :param name: AMR name, e.g. ``AWSManagedRulesCommonRuleSet``.
    :param prod_version: version for PROD (and the default scope); ``None`` =
        the default version recorded in the bundled data (pinned at synth).
    :param dev_version: version for DEV; ``None`` = same as ``prod_version``.
    :param block_labels: label SUFFIXES -- not rule names -- the block
        constructs block: the part after the AMR's label namespace, e.g.
        ``NoUserAgent_Header`` (from rule ``NoUserAgent_HEADER``) or
        ``signal:automated_browser``. Matched at a ``:`` boundary against the
        labels of every version in use (prod and dev); each must match at
        least one. Every environment's block rule group gets every match, so a
        label only a newer dev version adds is a never-firing rule in prod
        until prod upgrades. Empty = count only.
    :param config: ``ManagedRuleGroupConfigs`` (WAF API JSON) -- required for
        configurable AMRs such as Bot Control, ATP, ACFP, Anti-DDoS.
    :param tags: optional ``{key: value}``. Unset = the AMR is deployed to the
        construct's prod/dev scopes. Set = the AMR gets its own policy (own
        priority block) deployed to a second version of those scopes narrowed to
        resources carrying all of these tags (on top of the construct's ``tags``),
        e.g. ``{"sql-database": "true"}`` for a use-case AMR.
    :param prod_scopes / dev_scopes: fully custom NSM scopes (``CfnScope`` or
        scope ARN) for this AMR in that environment, instead of the construct's
        scopes. An environment left ``None`` keeps the construct's scopes (tags
        still apply to it). Not combinable with ``tags``; need the construct's
        ``prod_scopes`` + ``dev_scopes``. ``CfnScope``s are used only for the
        WAF scope (REGIONAL / CLOUDFRONT) they cover.
    """

    name: str
    prod_version: Optional[str] = None
    dev_version: Optional[str] = None
    block_labels: Sequence[str] = ()
    config: Optional[list] = None
    tags: Optional[Mapping[str, str]] = None
    prod_scopes: Optional[Sequence[ScopeInput]] = None
    dev_scopes: Optional[Sequence[ScopeInput]] = None

    def __post_init__(self):
        if self.tags is not None and (
                not self.tags or not all(isinstance(k, str) and isinstance(v, str)
                                         for k, v in self.tags.items())):
            raise ValueError(f"{self.name}: tags must be a non-empty {{str: str}} mapping.")
        for env in ("prod", "dev"):
            scopes = getattr(self, f"{env}_scopes")
            if scopes is not None and (isinstance(scopes, (nsm.CfnScope, str)) or not scopes):
                raise ValueError(f"{self.name}: {env}_scopes needs a list of one or more "
                                 "scopes.")
        if self.tags and (self.prod_scopes or self.dev_scopes):
            raise ValueError(f"{self.name}: pass tags or prod_scopes/dev_scopes, not both.")

    @property
    def custom(self) -> bool:
        """Deployed separately from the construct's other AMRs."""
        return bool(self.tags or self.prod_scopes or self.dev_scopes)

    def scope_override(self) -> Optional[dict]:
        return {e: s for e, s in (("prod", self.prod_scopes), ("dev", self.dev_scopes))
                if s} or None

    def version(self, env: str) -> Optional[str]:
        if env == "dev" and self.dev_version is not None:
            return self.dev_version
        return self.prod_version


def _count_config(amr: AmrSpec, info) -> dict:
    managed = {
        "VendorName": "AWS",
        "Name": amr.name,
        "RuleActionOverrides": [
            {"Name": n, "ActionToUse": {"Count": {}}} for n in info.rule_names
        ],
    }
    # Pin to the version the data describes (the stored default when the
    # version is None) so a newer WAF default can't add rules that lack a Count
    # override and would run with their own Block action.
    if info.version:
        managed["Version"] = info.version
    if amr.config:
        managed["ManagedRuleGroupConfigs"] = amr.config
    return {"PreProcessFirewallManagerRuleGroups": [{
        "Name": sanitize(amr.name),
        "FirewallManagerStatement": {"ManagedRuleGroupStatement": managed},
        "OverrideAction": {"None": {}},
        "VisibilityConfig": visibility(amr.name),
    }]}


def _match_labels(amr: AmrSpec, versions, infos) -> list[tuple[str, str]]:
    """``(label, suffix)`` for every label, of any of the versions' ``infos``,
    matching a block suffix."""
    by_suffix = {_label_suffix(l, info.label_namespace): l
                 for info in infos for l in info.labels}
    unmatched = [p for p in amr.block_labels
                 if not any(_suffix_matches(s, p) for s in by_suffix)]
    if unmatched:
        shown = ", ".join(sorted({v or "default" for v in versions}))
        raise ValueError(
            f"{amr.name} ({shown}) has no label matching "
            f"block_labels {unmatched}; available suffixes: {sorted(by_suffix)[:50]}")
    return [(label, s) for s, label in sorted(by_suffix.items())
            if any(_suffix_matches(s, p) for p in amr.block_labels)]


class _AmrConstruct(NsmPolicyConstruct):
    def _check_custom_scopes(self, amrs) -> None:
        if any(a.scope_override() for a in amrs) and any(
                e == "all" for e, _ in self._inputs):
            raise ValueError("AmrSpec prod_scopes/dev_scopes need the construct's "
                             "prod_scopes and dev_scopes.")

    def _baseline_policies(self, amrs, rules, include=lambda a: True) -> None:
        """One policy per copy for the AMRs without ``tags``/custom scopes
        (``priority``), then one per other AMR, in its own block after that
        (``priority + 4 * (1 + i)``), on its narrowed or custom scopes.
        ``None`` entries in ``amrs`` hold a custom block open for an AMR added
        later; ``include`` filters AMRs without shifting any block index.
        ``rules(container, env, waf_scope, tag, amrs)``."""
        specs = [a for a in amrs if a is not None]
        self._check_custom_scopes(specs)
        plain = [a for a in specs if not a.custom and include(a)]
        slots = [a for a in amrs if a is None or a.custom]
        self._reserve_blocks(1 + len(slots))
        if plain:
            self._policy_per_copy(lambda c, env, w, tag: rules(c, env, w, tag, plain))
        for i, amr in enumerate(slots):
            if amr is None or not include(amr):
                continue
            self._policy_per_copy(
                lambda c, env, w, tag, amr=amr: rules(c, env, w, tag, [amr]),
                priority=self.priority + 4 * (1 + i),
                label=sanitize(f"{self._label}-{amr.name}"),
                tags={**(self.tags or {}), **amr.tags} if amr.tags else None,
                override=amr.scope_override())

    def _count_rules(self, container, env, waf_scope, tag, amrs) -> list[nsm.CfnRule]:
        rules = []
        for amr in amrs:
            info = _amr_data.describe(amr.name, amr.version(env), waf_scope)
            rules.append(self._nsm_rule(
                container, f"{sanitize(amr.name)}Count",
                f"{self._name_prefix}{amr.name}-{_version_slug(info.version)}-{tag}-Count",
                _count_config(amr, info)))
        return rules

    def _block_rules(self, container, env, waf_scope, tag, amrs,
                     prefix) -> list[nsm.CfnRule]:
        rules = []
        envs = sorted({e for e, _ in self._inputs})
        for amr in amrs:
            info = _amr_data.describe(amr.name, amr.version(env), waf_scope)
            # Labels of every version in use, so one block_labels list serves
            # prod and dev even when dev's newer version adds labels.
            versions = sorted({amr.version(e) or "" for e in envs})
            labels = _match_labels(amr, versions, [
                _amr_data.describe(amr.name, v or None, waf_scope) for v in versions])
            name = f"{self._name_prefix}{amr.name}-{_version_slug(info.version)}-{tag}-Block"
            waf_rules, seen = [], set()
            for label, suffix in labels:
                rule_name = sanitize(suffix)
                base, n = rule_name, 1
                while rule_name in seen:
                    rule_name, n = sanitize(f"{base}-{n}"), n + 1
                seen.add(rule_name)
                waf_rules.append({
                    "Name": rule_name,
                    "Action": {"Block": {}},
                    "Statement": {"AndStatement": {"Statements": [
                        {"LabelMatchStatement": {"Scope": "LABEL", "Key": label}},
                        {"NotStatement": {"Statement": {"LabelMatchStatement": {
                            "Scope": "LABEL", "Key": exception_label(suffix, prefix)}}}},
                    ]}},
                })
            group = self._rule_group(
                container, f"{sanitize(amr.name)}BlockGroup", name, waf_scope, waf_rules,
                # AND(label, NOT(label)) = 2 WCU per rule. The capacity is in
                # the name: the label set changes with either environment's
                # version, and a capacity change replaces the group.
                capacity=2 * len(waf_rules))
            rules.append(self._nsm_rule(container, f"{sanitize(amr.name)}Block", name,
                                        self._rule_group_ref(name, group)))
        return rules


class AmrsInCount(_AmrConstruct):
    """Baseline AMRs with every rule in Count, so they only add labels
    (guide priority 100). Pair with ``AmrBlockWithExceptions``."""

    DEFAULT_PRIORITY = 100

    def __init__(self, scope: Construct, construct_id: str, *,
                 amrs: Sequence[Optional[AmrSpec]], **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if not any(a is not None for a in amrs):
            raise ValueError(f"{construct_id} needs amrs.")
        self._baseline_policies(amrs, self._count_rules)


class AmrBlockWithExceptions(_AmrConstruct):
    """Blocks the ``block_labels`` of each baseline AMR unless the request
    carries the matching exception label (guide priority 9500).

    :param amrs: the AMRs whose ``block_labels`` to enforce (same specs as
        ``AmrsInCount``; AMRs without block labels are skipped).
    :param exception_label_prefix: namespace of the excepting label
        (``<prefix>:<suffix with : -> _>``, see ``exception_label``).
    """

    DEFAULT_PRIORITY = 9500

    def __init__(self, scope: Construct, construct_id: str, *,
                 amrs: Sequence[Optional[AmrSpec]], exception_label_prefix: str = "exception",
                 **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if not any(a is not None and a.block_labels for a in amrs):
            raise ValueError(f"{construct_id} needs amrs with block_labels.")
        self._baseline_policies(amrs, lambda c, env, waf_scope, tag, amrs:
                                self._block_rules(c, env, waf_scope, tag, amrs,
                                                  exception_label_prefix),
                                include=lambda a: bool(a.block_labels))


class AmrProtection(Construct):
    """``AmrsInCount`` and ``AmrBlockWithExceptions`` from one list of AMR
    specs. An AMR's optional ``tags`` or ``prod_scopes`` / ``dev_scopes`` narrow
    where it deploys (e.g. a use-case AMR on resources tagged
    ``sql-database = true``); the rest deploy to the construct's scopes.

    :param amrs: the AMRs, in count and (with ``block_labels``) block. A
        ``None`` entry skips one custom (tags / custom-scope) priority block, so
        an AMR added there later takes that slot without renumbering the ones
        after it.
    :param priorities: overrides of ``{"count": 100, "block": 9500}``.
    :param prod_scopes / dev_scopes / tags / name_prefix / removal_policy /
        existing_web_acl_resolution: passed to each (see ``NsmPolicyConstruct``).
    """

    DEFAULT_PRIORITIES = {"count": AmrsInCount.DEFAULT_PRIORITY,
                          "block": AmrBlockWithExceptions.DEFAULT_PRIORITY}

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        amrs: Sequence[Optional[AmrSpec]],
        exception_label_prefix: str = "exception",
        priorities: Optional[Mapping[str, int]] = None,
        prod_scopes: Optional[Sequence[nsm.CfnScope]] = None,
        dev_scopes: Optional[Sequence[nsm.CfnScope]] = None,
        tags: Optional[Mapping[str, str]] = None,
        name_prefix: str = "",
        removal_policy: Optional[RemovalPolicy] = None,
        existing_web_acl_resolution: str = "RETROFIT",
    ) -> None:
        super().__init__(scope, construct_id)
        if not any(a is not None for a in amrs):
            raise ValueError("AmrProtection needs amrs.")
        unknown = sorted(set(priorities or {}) - set(self.DEFAULT_PRIORITIES))
        if unknown:
            raise ValueError(f"priorities keys {unknown} unknown; expected some of "
                             f"{sorted(self.DEFAULT_PRIORITIES)}.")
        prio = {**self.DEFAULT_PRIORITIES, **(priorities or {})}
        common = dict(prod_scopes=prod_scopes, dev_scopes=dev_scopes, tags=tags,
                      name_prefix=name_prefix, removal_policy=removal_policy,
                      existing_web_acl_resolution=existing_web_acl_resolution)

        self.count = AmrsInCount(self, "AmrsInCount", amrs=amrs,
                                 priority=prio["count"], **common)
        self.block = None
        if any(a is not None and a.block_labels for a in amrs):
            self.block = AmrBlockWithExceptions(
                self, "AmrBlockWithExceptions", amrs=amrs,
                exception_label_prefix=exception_label_prefix,
                priority=prio["block"], **common)
