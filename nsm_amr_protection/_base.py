"""Shared plumbing for the NSM best-practice constructs: input scopes, priority
slots, NSM rules / policies / deployments, and WAF rule groups.

Every construct protects the resources in its scopes:

  * no scopes given -- the shared best-practice default, ``default_scopes``:
    every internet-facing ALB, API Gateway stage and (in a us-east-1 stack)
    CloudFront distribution in every account of the organization, as one
    environment ("All");
  * ``prod_scopes`` + ``dev_scopes`` -- lists of native ``nsm.CfnScope``
    objects, e.g. ``Accounts.scopes(...)``. Managed rule versions can differ per
    environment. A scope is CLOUDFRONT if it covers only CloudFront
    distributions (needs a us-east-1 stack), REGIONAL if it covers none; NSM
    can't mix the two in one scope.

``tags=`` narrows them to resources carrying all of the tags (e.g. one
application), via scopes with the same account filter and resource selections
AND the tags. Narrowed scopes are shared by every construct in the stack.

A WAF INSPECTION construct at priority ``p`` owns ``p .. p+3`` -- one policy
per environment and WAF scope: PROD (or All) REGIONAL, PROD (or All)
CLOUDFRONT, DEV REGIONAL, DEV CLOUDFRONT -- so adding a CloudFront scope or an
environment later never renumbers anything. Priorities must be unique per
account and region (per firewall type), so overlapping constructs in one stack
fail synth.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Mapping, Optional, Sequence

from aws_cdk import CfnResource, RemovalPolicy, Stack, Token
from aws_cdk import aws_networksecuritymanager as nsm
from constructs import Construct

from ._rule_group_delay import delayed_rule_group_arn

ALB_TYPE = "AWS::ElasticLoadBalancingV2::LoadBalancer::application"
API_GATEWAY_STAGE_TYPE = "AWS::ApiGateway::Stage"
CLOUDFRONT_TYPE = "AWS::CloudFront::Distribution"
#: Resource types Shield Advanced protects.
SHIELD_RESOURCE_TYPES = (ALB_TYPE, "AWS::ElasticLoadBalancing::LoadBalancer",
                         "AWS::EC2::EIP", CLOUDFRONT_TYPE)

_NAME_MAX = 128
_INVALID = re.compile(r"[^A-Za-z0-9\-_]")
WAF_SCOPE_TAG = {"REGIONAL": "Regional", "CLOUDFRONT": "CloudFront"}
ENV_TAG = {"all": "All", "prod": "Prod", "dev": "Dev"}
# Slot of each (environment, WAF scope) copy within a priority block.
_SLOT = {("all", "REGIONAL"): 0, ("all", "CLOUDFRONT"): 1,
         ("prod", "REGIONAL"): 0, ("prod", "CLOUDFRONT"): 1,
         ("dev", "REGIONAL"): 2, ("dev", "CLOUDFRONT"): 3}
_WEB_ACL_RESOLUTIONS = ("RETROFIT", "OVERRIDE_ASSOCIATION", "NO_REMEDIATION")


def sanitize(value: str) -> str:
    return (_INVALID.sub("-", value)[:_NAME_MAX]) or "x"


def visibility(metric: str) -> dict:
    return {
        "SampledRequestsEnabled": True,
        "CloudWatchMetricsEnabled": True,
        "MetricName": sanitize(metric),
    }


def _member(mapping: Mapping, camel: str):
    """``mapping[camel]``, or its PascalCase spelling (scope JSON accepts both)."""
    if camel in mapping:
        return mapping[camel]
    return mapping.get(camel[0].upper() + camel[1:])


def _key(camel: str, pascal: bool) -> str:
    return camel[0].upper() + camel[1:] if pascal else camel


def public_alb_selection() -> dict:
    """Resource selection matching internet-facing ALBs only."""
    return {"include": {"expression": {"criteria": {"albConfig": {
        "scheme": "internet-facing"}}}}}


def public_facing_resources(waf_scope: str) -> dict:
    """Resource selections of the public-facing resources of a WAF scope:
    internet-facing ALBs and API Gateway stages (REGIONAL), or CloudFront
    distributions (CLOUDFRONT)."""
    if waf_scope == "CLOUDFRONT":
        return {CLOUDFRONT_TYPE: {"includeAll": True}}
    return {ALB_TYPE: public_alb_selection(), API_GATEWAY_STAGE_TYPE: {"includeAll": True}}


def default_scopes(scope: Construct) -> list[nsm.CfnScope]:
    """The best-practice default scopes, shared by every construct in the
    stack: every public-facing resource in every account of the organization
    -- ``Public-Facing-Regional`` (internet-facing ALBs, API Gateway stages)
    and, if the stack is in us-east-1, ``Public-Facing-CloudFront``
    (CloudFront distributions; NSM can't mix them with regional resources)."""
    stack = Stack.of(scope)
    waf_scopes = ["REGIONAL"]
    if not Token.is_unresolved(stack.region) and stack.region == "us-east-1":
        waf_scopes.append("CLOUDFRONT")
    scopes = []
    for waf_scope in waf_scopes:
        cid = f"NsmDefault{WAF_SCOPE_TAG[waf_scope]}Scope"
        scopes.append(stack.node.try_find_child(cid) or nsm.CfnScope(
            stack, cid,
            scope_name=f"Public-Facing-{WAF_SCOPE_TAG[waf_scope]}",
            scope_configuration=json.dumps({
                "accountFilter": {"includeAll": {}},
                "resourceScopes": public_facing_resources(waf_scope),
            }),
        ))
    return scopes


@dataclass(frozen=True)
class Accounts:
    """The AWS accounts and/or AWS Organizations OUs that make up an environment.

    :param account_ids: AWS account IDs (strings, to keep leading zeros).
    :param organizational_units: OU IDs, e.g. ``ou-ab12-cdef3456``.
    :param name: scope name ``WafBestPractices`` gives the environment's NSM
        scopes (``<name>-Regional`` / ``<name>-CloudFront``); ``None`` =
        ``<name_prefix>Prod`` / ``<name_prefix>Dev``.
    """

    account_ids: Sequence[str] = ()
    organizational_units: Sequence[str] = ()
    name: Optional[str] = None

    def to_account_filter(self) -> dict:
        include = {}
        if self.account_ids:
            include["accountIds"] = list(self.account_ids)
        if self.organizational_units:
            include["organizationalUnits"] = list(self.organizational_units)
        return {"include": include}

    def scopes(self, scope: Construct, construct_id: str, scope_name: str,
               include_cloudfront: bool = True) -> list[nsm.CfnScope]:
        """NSM scopes over these accounts' public-facing resources:
        ``[regional, cloudfront]`` -- ``<construct_id>Regional`` /
        ``<scope_name>-Regional`` over internet-facing ALBs and API Gateway
        stages, and ``<construct_id>CloudFront`` / ``<scope_name>-CloudFront``
        over CloudFront distributions (left out if not ``include_cloudfront``)."""
        if not (self.account_ids or self.organizational_units):
            raise ValueError("Accounts needs account_ids and/or organizational_units.")
        waf_scopes = ["REGIONAL"] + (["CLOUDFRONT"] if include_cloudfront else [])
        return [nsm.CfnScope(
            scope, f"{construct_id}{WAF_SCOPE_TAG[w]}",
            scope_name=f"{scope_name}-{WAF_SCOPE_TAG[w]}",
            scope_configuration=json.dumps({
                "accountFilter": self.to_account_filter(),
                "resourceScopes": public_facing_resources(w),
            }),
        ) for w in waf_scopes]


@dataclass(frozen=True)
class ManagedRule:
    """One managed rule group (AWS or AWS Marketplace) in an NSM INSPECTION rule.

    :param prod_version / dev_version: ``None`` = WAF's default
        (``dev_version`` ``None`` = same as ``prod_version``).
    :param config: ``ManagedRuleGroupConfigs`` (WAF API JSON).
    :param scope_down_statement: WAF API JSON statement.
    :param rule_action_overrides: ``RuleActionOverrides`` (WAF API JSON).
    :param count_only: run with ``OverrideAction: Count``, to try it out.
    """

    name: str
    vendor_name: str = "AWS"
    prod_version: Optional[str] = None
    dev_version: Optional[str] = None
    config: Optional[list] = None
    scope_down_statement: Optional[dict] = None
    rule_action_overrides: Optional[list] = None
    count_only: bool = False

    def version(self, env: str) -> Optional[str]:
        if env == "dev" and self.dev_version is not None:
            return self.dev_version
        return self.prod_version


@dataclass(frozen=True)
class _ScopeInfo:
    scope: nsm.CfnScope
    where: str
    account_filter: dict
    resources: dict
    pascal: bool
    waf_scope: str
    included: frozenset   # account IDs / OUs it explicitly includes


def _parse_scope(where: str, scope: nsm.CfnScope) -> _ScopeInfo:
    raw = scope.scope_configuration if isinstance(scope, nsm.CfnScope) else None
    if not isinstance(raw, str) or Token.is_unresolved(raw):
        raise ValueError(f"{where} must be a CfnScope whose scope_configuration is a "
                         "JSON string known at synth.")
    config = json.loads(raw)
    account_filter = _member(config, "accountFilter")
    resources = _member(config, "resourceScopes") or {}
    if not account_filter or not resources:
        raise ValueError(f"{where} needs an account filter and resource scopes.")
    if CLOUDFRONT_TYPE in resources and len(resources) > 1:
        raise ValueError(f"{where} mixes {CLOUDFRONT_TYPE} with regional resource "
                         "types; NSM needs them in separate scopes.")
    include = _member(account_filter, "include") or {}
    return _ScopeInfo(
        scope=scope, where=where, account_filter=account_filter, resources=resources,
        pascal="AccountFilter" in config,
        waf_scope="CLOUDFRONT" if CLOUDFRONT_TYPE in resources else "REGIONAL",
        included=frozenset(_member(include, "accountIds") or [])
        | frozenset(_member(include, "organizationalUnits") or []),
    )


def _covers(scope, waf_scope: str) -> bool:
    """Whether a custom scope can hold ``waf_scope`` resources: a ``CfnScope``
    only the WAF scope it covers; a scope ARN (not inspectable) always."""
    if not isinstance(scope, nsm.CfnScope):
        return True
    try:
        return _parse_scope("custom scope", scope).waf_scope == waf_scope
    except ValueError:
        return True


def _narrow(selection: dict, tags: Mapping[str, str], pascal: bool, where: str) -> dict:
    """``selection`` AND resources carrying all of ``tags``."""
    k = lambda name: _key(name, pascal)  # noqa: E731
    tag_leaf = {k("criteria"): {k("tags"): dict(tags)}}
    if _member(selection, "includeAll"):
        return {k("include"): {k("expression"): tag_leaf}}
    for kind, negate in (("include", False), ("exclude", True)):
        chosen = _member(selection, kind)
        if chosen is None:
            continue
        if _member(chosen, "explicitArns"):
            raise ValueError(f"{where} selects explicit ARNs, which can't be narrowed "
                             "by tags; pass scopes for this construct instead.")
        expression = _member(chosen, "expression")
        if negate:
            expression = {k("not"): expression}
        # Flatten a top-level AND to stay within NSM's 2 levels of nesting.
        terms = _member(expression, "and") if not negate else None
        terms = list(terms) if terms is not None else [expression]
        return {k("include"): {k("expression"): {k("and"): terms + [tag_leaf]}}}
    raise ValueError(f"{where} has a resource selection that isn't includeAll, "
                     "include or exclude.")


class _StackRegistry(Construct):
    """Per-stack state shared by every construct -- reserved priorities and the
    tag-narrowed scopes -- held by a (resource-free) child of the stack."""

    _ID = "NsmBestPracticesRegistry"

    def __init__(self, stack: Stack):
        super().__init__(stack, self._ID)
        self.priorities: dict[str, list[tuple[str, int, int]]] = {}
        self.narrowed: dict[str, nsm.CfnScope] = {}

    @classmethod
    def of(cls, scope: Construct) -> "_StackRegistry":
        stack = Stack.of(scope)
        return stack.node.try_find_child(cls._ID) or cls(stack)


class NsmPolicyConstruct(Construct):
    """Base of the best-practice constructs. Subclasses build their NSM rules
    and policies with the helpers below.

    :param prod_scopes / dev_scopes: both or neither; neither = ``default_scopes``.
    :param priority: first slot of the construct's priority block;
        ``None`` = the class's guide default.
    :param tags: only resources carrying all of these tags.
    :param name_prefix: prepended to every WAF/NSM resource name. Policy and
        custom rule group names carry the construct id; managed rule NSM rules
        are named after the rule group (``<prefix><rule group>-<env>-<scope>``).
    :param removal_policy: applied to every resource vended.
    :param existing_web_acl_resolution: ``RETROFIT`` |
        ``OVERRIDE_ASSOCIATION`` | ``NO_REMEDIATION`` -- what NSM does to an
        in-scope resource that already has your own web ACL.
    """

    #: Guide priority; subclasses override.
    DEFAULT_PRIORITY = 0
    FIREWALL_TYPE = "WAF"

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        prod_scopes: Optional[Sequence[nsm.CfnScope]] = None,
        dev_scopes: Optional[Sequence[nsm.CfnScope]] = None,
        priority: Optional[int] = None,
        tags: Optional[Mapping[str, str]] = None,
        name_prefix: str = "",
        removal_policy: Optional[RemovalPolicy] = None,
        existing_web_acl_resolution: str = "RETROFIT",
    ) -> None:
        super().__init__(scope, construct_id)
        if existing_web_acl_resolution not in _WEB_ACL_RESOLUTIONS:
            raise ValueError(f"existing_web_acl_resolution must be one of "
                             f"{_WEB_ACL_RESOLUTIONS}, got {existing_web_acl_resolution!r}.")
        self.priority = self.DEFAULT_PRIORITY if priority is None else priority
        if self.priority < 1:
            raise ValueError("NSM policy priorities must be >= 1.")
        self.tags = dict(tags) if tags else None
        self._label = sanitize(f"{name_prefix}{construct_id}")
        self._name_prefix = name_prefix
        self._removal_policy = removal_policy
        self._existing_web_acl_resolution = existing_web_acl_resolution
        self._registry = _StackRegistry.of(self)

        if (prod_scopes is None) != (dev_scopes is None):
            raise ValueError("pass both prod_scopes and dev_scopes, or neither (for the "
                             "best-practice default scope).")
        envs = ({"all": default_scopes(self)} if prod_scopes is None
                else {"prod": prod_scopes, "dev": dev_scopes})
        #: Input scopes parsed, by (environment, WAF scope).
        self._inputs: dict[tuple[str, str], list[_ScopeInfo]] = {}
        for env, scopes in envs.items():
            if isinstance(scopes, nsm.CfnScope) or not scopes:
                raise ValueError(f"{env}_scopes needs a list of one or more CfnScopes.")
            for i, input_scope in enumerate(scopes):
                info = _parse_scope(f"{env}_scopes[{i}]", input_scope)
                self._inputs.setdefault((env, info.waf_scope), []).append(info)
        if "prod" in envs:
            shared = set.intersection(*(
                {a for (e, _), infos in self._inputs.items() if e == env
                 for info in infos for a in info.included} for env in ("prod", "dev")))
            if shared:
                raise ValueError(f"{sorted(shared)} are in both prod_scopes and dev_scopes.")
        region = Stack.of(self).region
        if any(w == "CLOUDFRONT" for _, w in self._inputs) and (
                Token.is_unresolved(region) or region != "us-east-1"):
            raise ValueError("CloudFront scopes require the stack to be deployed to "
                             "us-east-1 (CLOUDFRONT WAF resources only exist there).")

        #: Everything vended.
        self.policies: list[CfnResource] = []
        self.rules: list[nsm.CfnRule] = []
        self.deployments: list[nsm.CfnDeployment] = []
        self.rule_groups: list[CfnResource] = []
        self._ready_arns: dict[str, str] = {}  # rule group path -> ARN after its delay

    # -- priorities ----------------------------------------------------------

    def _reserve(self, first: int, last: int) -> None:
        taken = self._registry.priorities.setdefault(self.FIREWALL_TYPE, [])
        for owner, lo, hi in taken:
            if first <= hi and lo <= last:
                raise ValueError(f"{self.node.path} priorities {first}-{last} overlap "
                                 f"{owner} priorities {lo}-{hi}; pass priority=.")
        taken.append((self.node.path, first, last))

    def _reserve_blocks(self, count: int = 1) -> None:
        self._reserve(self.priority, self.priority + 4 * count - 1)

    # -- scopes ----------------------------------------------------------------

    def _copies(self):
        """``(env, waf_scope, tag)`` of every copy, in slot order."""
        for env, waf_scope in sorted(self._inputs, key=lambda k: (_SLOT[k], k[0])):
            yield env, waf_scope, f"{ENV_TAG[env]}-{WAF_SCOPE_TAG[waf_scope]}"

    @staticmethod
    def _slot(env, waf_scope) -> int:
        return _SLOT[(env, waf_scope)]

    @property
    def _waf_scopes(self) -> list[str]:
        return sorted({w for _, w in self._inputs})

    def _scope_arns(self, env, waf_scope, tags=None, shield=False,
                    override: Optional[Mapping] = None) -> list[str]:
        """Scope ARNs a copy deploys to: ``override[env]`` if given, else per
        input scope, the scope itself or one narrowed to ``tags`` (default: the
        construct's) and, if ``shield``, to Shield-protectable resource types."""
        if override and override.get(env) is not None:
            custom = override[env]
            custom = custom if isinstance(custom, (list, tuple)) else [custom]
            return [s.attr_scope_arn if isinstance(s, nsm.CfnScope) else s
                    for s in custom if _covers(s, waf_scope)]
        tags = self.tags if tags is None else tags
        arns = []
        for info in self._inputs[(env, waf_scope)]:
            resources = info.resources
            if shield:
                resources = {t: s for t, s in resources.items() if t in SHIELD_RESOURCE_TYPES}
                if not resources:
                    continue
            if tags:
                resources = {t: _narrow(s, tags, info.pascal, info.where)
                             for t, s in resources.items()}
            if resources == info.resources:
                arns.append(info.scope.attr_scope_arn)
            else:
                arns.append(self._narrowed_scope(info, resources, tags, shield).attr_scope_arn)
        return arns

    def _narrowed_scope(self, info: _ScopeInfo, resources, tags, shield) -> nsm.CfnScope:
        """Scope over ``info``'s accounts with ``resources``, shared stack-wide."""
        tag_key = "-".join(f"{k}-{v}" for k, v in sorted((tags or {}).items()))
        base = info.scope.scope_name
        base = base if not Token.is_unresolved(base) else info.scope.node.id
        name = "-".join(p for p in (base, "Shield" if shield else "", tag_key) if p)
        if name not in self._registry.narrowed:
            stack = Stack.of(self)
            p = info.pascal
            scope = nsm.CfnScope(
                stack, sanitize(f"NsmScope{name}").replace("-", ""),
                scope_name=sanitize(name),
                scope_configuration=json.dumps({
                    _key("accountFilter", p): info.account_filter,
                    _key("resourceScopes", p): resources,
                }),
            )
            self._apply_removal(scope)
            self._registry.narrowed[name] = scope
        return self._registry.narrowed[name]

    def _all_scope_arns(self) -> list[str]:
        return list(dict.fromkeys(arn for env, waf_scope, _ in self._copies()
                                  for arn in self._scope_arns(env, waf_scope)))

    def _account_sources(self):
        """``(account IDs, OUs)`` the input scopes include; ``None`` if any
        input's account filter isn't an include list."""
        accounts, ous = [], []
        for infos in self._inputs.values():
            for info in infos:
                include = _member(info.account_filter, "include")
                if not include:
                    return None
                accounts += _member(include, "accountIds") or []
                ous += _member(include, "organizationalUnits") or []
        return list(dict.fromkeys(accounts)), list(dict.fromkeys(ous))

    # -- policy shapes -------------------------------------------------------

    def _policy_per_copy(self, build, priority=None, label=None, tags=None,
                         override=None) -> None:
        """One policy per copy at ``priority + slot`` holding the NSM rules
        ``build(container, env, waf_scope, tag)`` returns."""
        priority = self.priority if priority is None else priority
        label = label or self._label
        for env, waf_scope, tag in self._copies():
            container = Construct(self, sanitize(f"{label}{tag}").replace("-", ""))
            arns = self._scope_arns(env, waf_scope, tags=tags, override=override)
            if override and not arns:
                continue  # custom scopes cover no resources of this WAF scope
            rules = build(container, env, waf_scope, tag)
            self._policy(container, f"{label}-{tag}", priority + self._slot(env, waf_scope),
                         rules, arns)

    def _rule_group_policy(self, build, capacity_in_name=True) -> None:
        """A WAF rule group + NSM rule per WAF scope -- from
        ``build(container, waf_scope) -> (rules, capacity)`` -- shared by every
        environment, then one policy per copy."""
        nsm_rules = {}
        for waf_scope in self._waf_scopes:
            container = Construct(self, f"RuleGroup{WAF_SCOPE_TAG[waf_scope]}")
            rules, capacity = build(container, waf_scope)
            name = f"{self._label}-{WAF_SCOPE_TAG[waf_scope]}"
            group = self._rule_group(container, "RuleGroup", name, waf_scope, rules,
                                     capacity, capacity_in_name)
            nsm_rules[waf_scope] = self._nsm_rule(
                container, "Rule", name, self._rule_group_ref(name, group))
        self._policy_per_copy(lambda c, env, waf_scope, tag: [nsm_rules[waf_scope]])

    def _configuration_policy(self, fields: Mapping) -> None:
        """One CONFIGURATION rule per field (NSM allows one root field per
        rule) in one policy over every input scope."""
        self._reserve(self.priority, self.priority)
        rules = [self._nsm_rule(self, f"{sanitize(name)}Rule", f"{self._label}-{name}",
                                {name: value}, rule_type="CONFIGURATION")
                 for name, value in fields.items()]
        self._policy(self, self._label, self.priority, rules, self._all_scope_arns())

    # -- resources -----------------------------------------------------------

    def _rule_group_ref(self, name: str, group: CfnResource) -> dict:
        """Rule configuration referencing ``group`` through its delay, so the
        NSM rule is only created a while after the group."""
        return self._rule_group_ref_to(name, self._ready_arns[group.node.path])

    @staticmethod
    def _rule_group_ref_to(name: str, arn: str) -> dict:
        return {"PreProcessFirewallManagerRuleGroups": [{
            "Name": sanitize(name),
            # WAF API naming: all-caps "ARN".
            "FirewallManagerStatement": {"RuleGroupReferenceStatement": {"ARN": arn}},
            "OverrideAction": {"None": {}},
            "VisibilityConfig": visibility(name),
        }]}

    @staticmethod
    def _managed_config(rule: ManagedRule, env: str) -> dict:
        managed = {"VendorName": rule.vendor_name, "Name": rule.name}
        optional = {"Version": rule.version(env), "ManagedRuleGroupConfigs": rule.config,
                    "ScopeDownStatement": rule.scope_down_statement,
                    "RuleActionOverrides": rule.rule_action_overrides}
        managed.update({k: v for k, v in optional.items() if v})
        return {"PreProcessFirewallManagerRuleGroups": [{
            "Name": sanitize(rule.name),
            "FirewallManagerStatement": {"ManagedRuleGroupStatement": managed},
            "OverrideAction": {"Count": {}} if rule.count_only else {"None": {}},
            "VisibilityConfig": visibility(rule.name),
        }]}

    def _rule_group(self, container, cid, name, waf_scope, rules, capacity,
                    capacity_in_name=True) -> CfnResource:
        """WAF rule group from CloudFormation ``Rule`` JSON (``Priority`` and
        ``VisibilityConfig`` filled in). With ``capacity_in_name``, a capacity
        change replaces the group under a new name instead of clashing."""
        name = sanitize(f"{name}-{capacity}wcu" if capacity_in_name else name)
        group = CfnResource(container, cid, type="AWS::WAFv2::RuleGroup", properties={
            "Name": name,
            "Scope": waf_scope,
            "Capacity": capacity,
            "Rules": [{**r, "Priority": i,
                       "VisibilityConfig": r.get("VisibilityConfig") or visibility(r["Name"])}
                      for i, r in enumerate(rules)],
            "VisibilityConfig": visibility(name),
        })
        # Always retain: a rule group can't be deleted while a web ACL still
        # references it, so deleting it with the stack can fail or strand it.
        group.apply_removal_policy(RemovalPolicy.RETAIN)
        self.rule_groups.append(group)
        self._ready_arns[group.node.path] = delayed_rule_group_arn(
            container, f"{cid}Delay", group)
        return group

    def _nsm_rule(self, container, cid, name, config, rule_type="INSPECTION") -> nsm.CfnRule:
        rule = nsm.CfnRule(
            container, cid,
            rule_name=sanitize(name),
            rule_type=rule_type,
            firewall_type="WAF",
            # JSON string; to_json_string resolves tokens such as rule-group ARNs.
            configuration=Stack.of(self).to_json_string(config),
        )
        self._apply_removal(rule)
        self.rules.append(rule)
        return rule

    def _policy(self, container, name, priority, rules, scope_arns) -> CfnResource:
        config = {"RemediationEnabled": True, "ResourcesCleanUp": True}
        if self.FIREWALL_TYPE == "WAF":
            config["WafConfig"] = {
                "ConflictResolution": "MERGE_WHERE_APPLICABLE",
                "ExistingCustomerWebACLResolution": self._existing_web_acl_resolution,
            }
        properties = {"PolicyName": sanitize(name), "FirewallType": self.FIREWALL_TYPE,
                      "Priority": priority, "PolicyConfiguration": config}
        if rules:
            properties["AssociatedTemplateAndRuleList"] = [
                {"RuleArn": r.attr_rule_arn} for r in rules]
        # No native CfnPolicy L1 in aws_networksecuritymanager yet.
        policy = CfnResource(container, "Policy",
                             type="AWS::NetworkSecurityManager::Policy", properties=properties)
        self._apply_removal(policy)
        self.policies.append(policy)
        # NSM takes exactly one scope per deployment.
        for i, arn in enumerate(scope_arns):
            deployment = nsm.CfnDeployment(
                container, f"Deployment{i or ''}",
                deployment_name=sanitize(f"{name}-deployment" + (f"-{i}" if i else "")),
                associated_policy_list=[nsm.CfnDeployment.AssociatedPolicyProperty(
                    policy_arn=policy.get_att("PolicyArn").to_string())],
                associated_scope_list=[nsm.CfnDeployment.AssociatedScopeProperty(
                    scope_arn=arn)],
                deployment_configuration=nsm.CfnDeployment.DeploymentConfigurationProperty(
                    enable_cross_account_visibility=True),
            )
            self._apply_removal(deployment)
            self.deployments.append(deployment)
        return policy

    def _apply_removal(self, resource) -> None:
        if self._removal_policy is not None:
            resource.apply_removal_policy(self._removal_policy)
