"""One app team's exceptions to the AMR block rules. The team gives a prefix,
its NSM scope JSON and its WAF rule JSON; everything else is vended:

    AppException(
        stack, "Orders",
        prefix="Customer-App-Orders",
        scope={
            "accountFilter": {"include": {"organizationalUnits": ["ou-ab12-cdef3456"]}},
            "resourceScopes": {
                "AWS::ElasticLoadBalancingV2::LoadBalancer::application": {
                    "include": {"expression": {"criteria": {"tags": {"application": "orders"}}}}},
            },
        },
        rules=[{
            "Statement": {"ByteMatchStatement": {
                "SearchString": "/cms/save",
                "FieldToMatch": {"UriPath": {}},
                "PositionalConstraint": "STARTS_WITH",
                "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            }},
            "Label": "CrossSiteScripting_Body",
        }],
    )

Per WAF scope the scope JSON covers -- regional resources and/or CloudFront
distributions, split into separate NSM scopes since NSM can't mix them -- it
vends ``<prefix>-<Regional|CloudFront>`` (NSM scope and policy), a WAF rule
group ``<prefix>-Exceptions-<Regional|CloudFront>-<capacity>wcu`` holding the
rules, its NSM rule ``<prefix>-Exceptions-<Regional|CloudFront>`` and the
deployment ``<prefix>-<Regional|CloudFront>-deployment``.

Each rule is just two keys: ``Statement``, the WAF statement that matches the
requests the app needs let through (CloudFormation / console JSON), and
``Label``, the AMR label *suffix* to except -- e.g. ``CrossSiteScripting_Body``,
or a list of suffixes. The rule becomes a ``Count`` rule that adds the label
``exception:<suffix>`` (see ``exception_label``), which the AMR block rule for
that suffix skips; only suffixes in an ``AmrSpec``'s ``block_labels`` matter.
Rule name, priority (list order), action and metrics are filled in.

Policy priorities: each ``AppException`` is given an ``order`` (0, 1, 2, ...)
by its owner and takes ``200 + 4 * order`` (regional ``N``, CloudFront ``N+1``;
the other two stay spare). The order is the app's permanent slot: removing an
app leaves a gap and never renumbers the others, so pick a new number for a new
app, never reuse a live one. There is no auto-numbering. Exception policies
only add labels, so the relative order of apps doesn't matter. ``priority=``
pins a raw priority instead of an ``order``.

Capacity: 10 WCU per rule group, enough for a few string matches; pass
``capacity=`` for more. A change replaces the rule group, since the capacity
is in its name.
"""

import json
from typing import Mapping, Optional, Sequence, Union

from aws_cdk import CfnResource, RemovalPolicy, Stack, Token
from aws_cdk import aws_networksecuritymanager as nsm
from constructs import Construct

from ._base import (CLOUDFRONT_TYPE, WAF_SCOPE_TAG, _WEB_ACL_RESOLUTIONS, NsmPolicyConstruct,
                    _member, _StackRegistry, sanitize, visibility)
from ._rule_group_delay import delayed_rule_group_arn
from .construct import exception_label

# Guide range for application exceptions: after the AMRs in count (100+),
# before the AMR blocks (9500+).
_FIRST_PRIORITY, _LAST_PRIORITY = 200, 9499
# Slots per app: regional, CloudFront, and two spare, so a later scope never
# has to renumber a neighbour.
_SLOTS = 4
_SLOT = {"REGIONAL": 0, "CLOUDFRONT": 1}

_DEFAULT_CAPACITY = 10
_REFERENCES = ("IPSetReferenceStatement", "RegexPatternSetReferenceStatement")


def _cfn_arns(value):
    """WAF API ``ARN`` -> CloudFormation ``Arn`` in reference statements, so
    rule JSON copied from the console works."""
    if isinstance(value, list):
        return [_cfn_arns(v) for v in value]
    if not isinstance(value, dict):
        return value
    out = {k: _cfn_arns(v) for k, v in value.items()}
    for ref in _REFERENCES:
        if isinstance(out.get(ref), dict) and "ARN" in out[ref]:
            out[ref] = {("Arn" if k == "ARN" else k): v for k, v in out[ref].items()}
    return out


class AppException(Construct):
    """One application's exceptions (see the module docstring).

    :param prefix: prefix of every resource name, e.g. ``Customer-App-Orders``;
        NSM names are unique per account and region.
    :param scope: NSM scope configuration JSON (dict or string) of the app's
        resources: ``accountFilter`` + ``resourceScopes``.
    :param rules: ``{"Statement": <WAF statement>, "Label": <AMR label suffix
        or list of suffixes>}`` per exception, in evaluation order.
    :param exception_label_prefix: namespace of the excepting label; must match
        the AMR block constructs' (default ``exception``).
    :param order: the app's permanent slot number, 0 or more; priorities are
        ``200 + 4 * order`` (+0 regional, +1 CloudFront). Required unless
        ``priority`` is given. Unique per stack.
    :param priority: alternative to ``order``: first of the app's four reserved
        priorities (200-9496).
    :param capacity: WCU per rule group; default: 10.
    :param existing_web_acl_resolution: ``RETROFIT`` |
        ``OVERRIDE_ASSOCIATION`` | ``NO_REMEDIATION``.
    :param removal_policy: applied to every resource vended except rule groups,
        which are always retained.
    """

    def __init__(
        self,
        parent: Construct,
        construct_id: str,
        /,
        *,
        prefix: str,
        scope: Union[Mapping, str],
        rules: Sequence[Mapping],
        order: Optional[int] = None,
        priority: Optional[int] = None,
        capacity: int = _DEFAULT_CAPACITY,
        exception_label_prefix: str = "exception",
        existing_web_acl_resolution: str = "RETROFIT",
        removal_policy: Optional[RemovalPolicy] = None,
    ) -> None:
        super().__init__(parent, construct_id)
        if existing_web_acl_resolution not in _WEB_ACL_RESOLUTIONS:
            raise ValueError(f"existing_web_acl_resolution must be one of "
                             f"{_WEB_ACL_RESOLUTIONS}, got {existing_web_acl_resolution!r}.")
        group_rules = self._group_rules(prefix, rules, exception_label_prefix)
        scope_configs = self._split_scope(scope)
        stack = Stack.of(self)
        if "CLOUDFRONT" in scope_configs and (Token.is_unresolved(stack.region)
                                              or stack.region != "us-east-1"):
            raise ValueError(f"{construct_id}: CloudFront scopes require the stack to be "
                             "deployed to us-east-1 (CLOUDFRONT WAF resources only exist "
                             "there).")
        self.priority = self._reserve(order, priority)

        #: Everything vended, by WAF scope.
        self.scopes: dict[str, nsm.CfnScope] = {}
        self.rule_groups: dict[str, CfnResource] = {}
        self.rules: dict[str, nsm.CfnRule] = {}
        self.policies: dict[str, CfnResource] = {}
        self.deployments: dict[str, nsm.CfnDeployment] = {}
        for waf_scope, scope_config in scope_configs.items():
            tag = WAF_SCOPE_TAG[waf_scope]
            name = sanitize(f"{prefix}-{tag}")
            group_name = sanitize(f"{prefix}-Exceptions-{tag}")
            nsm_scope = nsm.CfnScope(self, f"{tag}Scope", scope_name=name,
                                     scope_configuration=json.dumps(scope_config))
            group = CfnResource(self, f"{tag}RuleGroup", type="AWS::WAFv2::RuleGroup",
                                properties={
                "Name": sanitize(f"{group_name}-{capacity}wcu"),
                "Scope": waf_scope,
                "Capacity": capacity,
                "Rules": group_rules,
                "VisibilityConfig": visibility(group_name),
            })
            rule = nsm.CfnRule(
                self, f"{tag}Rule",
                rule_name=group_name,
                rule_type="INSPECTION",
                firewall_type="WAF",
                configuration=stack.to_json_string(
                    NsmPolicyConstruct._rule_group_ref_to(
                        group_name,
                        delayed_rule_group_arn(self, f"{tag}RuleGroupDelay", group))),
            )
            # No native CfnPolicy L1 in aws_networksecuritymanager yet.
            policy = CfnResource(self, f"{tag}Policy", type="AWS::NetworkSecurityManager::Policy",
                                 properties={
                "PolicyName": name,
                "FirewallType": "WAF",
                "Priority": self.priority + _SLOT[waf_scope],
                "PolicyConfiguration": {
                    "RemediationEnabled": True,
                    "ResourcesCleanUp": True,
                    "WafConfig": {
                        "ConflictResolution": "MERGE_WHERE_APPLICABLE",
                        "ExistingCustomerWebACLResolution": existing_web_acl_resolution,
                    },
                },
                "AssociatedTemplateAndRuleList": [{"RuleArn": rule.attr_rule_arn}],
            })
            deployment = nsm.CfnDeployment(
                self, f"{tag}Deployment",
                deployment_name=sanitize(f"{name}-deployment"),
                associated_policy_list=[nsm.CfnDeployment.AssociatedPolicyProperty(
                    policy_arn=policy.get_att("PolicyArn").to_string())],
                associated_scope_list=[nsm.CfnDeployment.AssociatedScopeProperty(
                    scope_arn=nsm_scope.attr_scope_arn)],
                deployment_configuration=nsm.CfnDeployment.DeploymentConfigurationProperty(
                    enable_cross_account_visibility=True),
            )
            if removal_policy is not None:
                for resource in (nsm_scope, rule, policy, deployment):
                    resource.apply_removal_policy(removal_policy)
            # Rule groups are always retained, regardless of removal_policy.
            group.apply_removal_policy(RemovalPolicy.RETAIN)
            self.scopes[waf_scope], self.rule_groups[waf_scope] = nsm_scope, group
            self.rules[waf_scope], self.policies[waf_scope] = rule, policy
            self.deployments[waf_scope] = deployment

    def _group_rules(self, prefix: str, rules: Sequence[Mapping],
                     label_prefix: str) -> list[dict]:
        if not rules:
            raise ValueError(f"{self.node.id} needs one or more rules.")
        out, seen = [], set()
        for i, raw in enumerate(rules):
            extra = sorted(set(raw) - {"Statement", "Label"})
            if extra:
                raise ValueError(f"{self.node.id} rule {i}: only Statement and Label are "
                                 f"allowed, got {extra}.")
            if "Statement" not in raw:
                raise ValueError(f"{self.node.id} rule {i} needs a Statement.")
            labels = raw.get("Label")
            labels = [labels] if isinstance(labels, str) else list(labels or [])
            if not labels or not all(isinstance(l, str) and l for l in labels):
                raise ValueError(f"{self.node.id} rule {i} needs a Label: an AMR label "
                                 "suffix, e.g. CrossSiteScripting_Body, or a list of them.")
            base = sanitize("-".join(labels))[:100]
            name, n = base, 1
            while name in seen:
                name, n = f"{base}-{n}", n + 1
            seen.add(name)
            out.append({
                "Name": name,
                "Priority": i,
                "Statement": _cfn_arns(dict(raw["Statement"])),
                "Action": {"Count": {}},
                "RuleLabels": [{"Name": exception_label(l, label_prefix)} for l in labels],
                "VisibilityConfig": visibility(f"{prefix}-{name}"),
            })
        return out

    def _split_scope(self, scope: Union[Mapping, str]) -> dict[str, dict]:
        """Scope JSON per WAF scope: CloudFront distributions apart from
        regional resources, each with the same account filter."""
        config = json.loads(scope) if isinstance(scope, str) else dict(scope)
        pascal = "AccountFilter" in config
        account_filter = _member(config, "accountFilter")
        resources = _member(config, "resourceScopes") or {}
        if not account_filter or not resources:
            raise ValueError(f"{self.node.id} scope needs accountFilter and resourceScopes.")
        split = {
            "REGIONAL": {t: s for t, s in resources.items() if t != CLOUDFRONT_TYPE},
            "CLOUDFRONT": {t: s for t, s in resources.items() if t == CLOUDFRONT_TYPE},
        }
        return {w: {("AccountFilter" if pascal else "accountFilter"): account_filter,
                    ("ResourceScopes" if pascal else "resourceScopes"): r}
                for w, r in split.items() if r}

    def _reserve(self, order: Optional[int], priority: Optional[int]) -> int:
        """Claim the app's block in the stack-wide registry the best-practice
        constructs use."""
        taken = _StackRegistry.of(self).priorities.setdefault("WAF", [])
        last_first = _LAST_PRIORITY - _SLOTS + 1
        max_order = (last_first - _FIRST_PRIORITY) // _SLOTS
        if (order is None) == (priority is None):
            raise ValueError(f"{self.node.path}: pass exactly one of order= (0-{max_order}, "
                             "the app's permanent slot) or priority=.")
        if order is not None:
            if not 0 <= order <= max_order:
                raise ValueError(f"{self.node.path} order must be 0-{max_order}, "
                                 f"got {order}.")
            priority = _FIRST_PRIORITY + _SLOTS * order
        elif not _FIRST_PRIORITY <= priority <= last_first:
            raise ValueError(f"{self.node.path} priority must be {_FIRST_PRIORITY}-"
                             f"{last_first} (after the AMRs in count, before the AMR "
                             f"blocks), got {priority}.")
        for owner, lo, hi in taken:
            if priority <= hi and lo <= priority + _SLOTS - 1:
                raise ValueError(f"{self.node.path} priorities {priority}-"
                                 f"{priority + _SLOTS - 1} are already taken by {owner} "
                                 f"({lo}-{hi}); use another order=.")
        taken.append((self.node.path, priority, priority + _SLOTS - 1))
        return priority
