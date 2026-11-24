"""The non-AMR constructs of the recommended NSM design for AWS WAF
(https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/firewall-types/aws-waf/recommended-design/docs/):

    priority  construct              guide item
    10        AntiDDoS               Anti-DDoS
    10        ShieldAdvanced         Shield Advanced (own priority space)
    20        WafS3Logging           WAF logging to S3 (central logging)
    30        IpAllowBlockList       IP allow and block lists
    40        ThreatIntel            Threat intelligence / block lists
    50        IpReputation           IP reputation
    60        GeoBlocking            Geo blocking
    70        RateLimit              Rate limits (blanket)
    200+      ApplicationExceptions  Application exceptions / protections (one per app)
    9600      PartnerManagedRules    Partner managed rules
    9700      BotControl             Bot Control
    9800      FraudControl           Fraud Control (one per app)
    10000     WafDefaults            WAF default things

(The AMR items -- 100, 101-199, 9500, 9501-9599 -- are in ``construct``.)

Each construct defaults to the guide: give it no scopes for every
public-facing resource in the organization (internet-facing ALBs, API Gateway
stages, CloudFront distributions), or ``prod_scopes`` + ``dev_scopes``;
``tags=`` narrows either. Per-application constructs default ``tags`` to
``{"application": <application>}``.

Rule-group JSON you pass in (application rules, threat-intel rules, rate-limit
scope-down) is CloudFormation ``AWS::WAFv2::RuleGroup`` JSON (e.g. ``Arn``);
JSON that goes into NSM rules (managed rule configs, scope-down statements,
rule action overrides) is WAF API JSON (e.g. ``ARN``).
"""

import dataclasses
import ipaddress
import re
from typing import Mapping, Optional, Sequence

from aws_cdk import Annotations, Aws, Fn, RemovalPolicy
from aws_cdk import aws_iam as iam
from aws_cdk import aws_s3 as s3
from aws_cdk import aws_wafv2 as wafv2
from constructs import Construct

from ._base import ManagedRule, NsmPolicyConstruct, WAF_SCOPE_TAG, sanitize, visibility
from .construct import exception_label

# WAF hard limit: a single IP set holds at most 10,000 CIDRs.
_MAX_IPSET_ADDRESSES = 10000
_COUNTRY = re.compile(r"^[A-Z]{2}$")
_RATE_WINDOWS = (60, 120, 300, 600)
_RATE_ACTIONS = ("Block", "Count", "Challenge", "Captcha")
_VENDED_LOG_BUCKET_PREFIX = "aws-waf-logs-"


def _rule(name, action, statement, **extra) -> dict:
    return {"Name": name, "Action": {action: {}}, "Statement": statement, **extra}


def _any_of(statements: list) -> dict:
    # OrStatement needs >= 2 statements.
    return statements[0] if len(statements) == 1 else {"OrStatement": {"Statements": statements}}


def _check_cidrs(where: str, cidrs: Sequence[str], version: int) -> list[str]:
    for c in cidrs:
        try:
            net = ipaddress.ip_network(c, strict=False)
        except ValueError as e:
            raise ValueError(f"{where}: {c!r} isn't a CIDR ({e}).") from None
        if "/" not in c or net.version != version:
            raise ValueError(f"{where}: {c!r} must be an IPv{version} CIDR, e.g. "
                             f"{'192.0.2.0/24' if version == 4 else '2001:db8::/32'}.")
    return list(cidrs)


def _ip_sets(owner, container, waf_scope, ipv4, ipv6, prefix="") -> dict[int, list]:
    """``{version: [CfnIPSet, ...]}`` holding the CIDRs, split into IP sets of
    at most 10,000 (the WAF limit); versions with no CIDRs are left out.
    ``prefix`` keeps the ids and names apart when one container holds several
    lists (e.g. ``"Allow"`` and ``"Block"``)."""
    sets = {}
    for version, cidrs in ((4, ipv4), (6, ipv6)):
        cidrs = _check_cidrs(f"{owner.node.id}.ipv{version}", cidrs, version)
        for n, i in enumerate(range(0, len(cidrs), _MAX_IPSET_ADDRESSES)):
            ip_set = wafv2.CfnIPSet(
                container, f"{prefix}IPv{version}Set{n}",
                name=sanitize(f"{owner._label}-{WAF_SCOPE_TAG[waf_scope]}-{prefix}IPv{version}-{n}"),
                scope=waf_scope, ip_address_version=f"IPV{version}",
                addresses=cidrs[i:i + _MAX_IPSET_ADDRESSES])
            owner._apply_removal(ip_set)
            sets.setdefault(version, []).append(ip_set)
    return sets


# -- managed rule groups -------------------------------------------------------

class _ManagedRules(NsmPolicyConstruct):
    """One policy per copy, one NSM rule per managed rule group, in order."""

    def __init__(self, scope, construct_id, *, rules: Sequence[ManagedRule], **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        if not rules:
            raise ValueError(f"{construct_id} needs rules.")
        self.managed_rules = list(rules)
        self._reserve_blocks()
        self._policy_per_copy(lambda c, env, waf_scope, tag: [
            self._nsm_rule(c, f"{sanitize(r.name)}Rule", f"{self._name_prefix}{r.name}-{tag}",
                           self._managed_config(self._scoped_down(r, waf_scope), env))
            for r in self.managed_rules])

    def _scoped_down(self, rule: ManagedRule, waf_scope: str) -> ManagedRule:
        """``rule`` as deployed to ``waf_scope``; subclasses add scope-downs."""
        return rule


#: Anti-DDoS defaults: challenge suspicious requests, except API and static
#: content (which can't solve a challenge); block only high-suspicion ones.
ANTI_DDOS_RULE = ManagedRule(
    "AWSManagedRulesAntiDDoSRuleSet",
    config=[{"AWSManagedRulesAntiDDoSRuleSet": {
        "ClientSideActionConfig": {"Challenge": {
            "UsageOfAction": "ENABLED",
            "Sensitivity": "HIGH",
            "ExemptUriRegularExpressions": [{"RegexString":
                r"\/api\/|\.(acc|avi|css|gif|ico|jpe?g|js|json|mp[34]|ogg|otf|pdf"
                r"|png|tiff?|ttf|webm|webp|woff2?|xml)$"}],
        }},
        "SensitivityToBlock": "LOW",
    }}],
)


class AntiDDoS(_ManagedRules):
    """Anti-DDoS AMR, first so it sees all traffic (guide priority 10).

    :param rule: the Anti-DDoS rule group and its config.
    """

    DEFAULT_PRIORITY = 10

    def __init__(self, scope: Construct, construct_id: str, *,
                 rule: ManagedRule = ANTI_DDOS_RULE, **kwargs) -> None:
        super().__init__(scope, construct_id, rules=[rule], **kwargs)


class IpReputation(_ManagedRules):
    """Amazon IP reputation and anonymous IP list AMRs (guide priority 50).

    :param ipv4 / ipv6: CIDRs the AMRs skip, e.g. corporate or partner egress
        on a hosting provider or VPN. They go into IP sets (split at 10,000
        CIDRs each, per WAF scope) that every rule's scope-down excludes,
        ANDed with a ``scope_down_statement`` the rule already has.
    """

    DEFAULT_PRIORITY = 50
    DEFAULT_RULES = (ManagedRule("AWSManagedRulesAmazonIpReputationList"),
                     ManagedRule("AWSManagedRulesAnonymousIpList"))

    def __init__(self, scope: Construct, construct_id: str, *,
                 rules: Sequence[ManagedRule] = DEFAULT_RULES,
                 ipv4: Sequence[str] = (), ipv6: Sequence[str] = (), **kwargs) -> None:
        # Set before super().__init__, which builds the policies.
        self._excluded_cidrs = (list(ipv4), list(ipv6))
        self._exclusions = {}
        super().__init__(scope, construct_id, rules=rules, **kwargs)

    def _scoped_down(self, rule: ManagedRule, waf_scope: str) -> ManagedRule:
        if not any(self._excluded_cidrs):
            return rule
        if waf_scope not in self._exclusions:
            container = Construct(self, f"IpSets{WAF_SCOPE_TAG[waf_scope]}")
            sets = _ip_sets(self, container, waf_scope, *self._excluded_cidrs)
            # WAF API JSON (NSM rule): all-caps "ARN".
            self._exclusions[waf_scope] = {"NotStatement": {"Statement": _any_of([
                {"IPSetReferenceStatement": {"ARN": s.attr_arn}}
                for version in sorted(sets) for s in sets[version]])}}
        exclusion = self._exclusions[waf_scope]
        statement = (exclusion if rule.scope_down_statement is None else
                     {"AndStatement": {"Statements": [rule.scope_down_statement, exclusion]}})
        return dataclasses.replace(rule, scope_down_statement=statement)


class PartnerManagedRules(_ManagedRules):
    """AWS Marketplace rule groups, after the free rules so blocked requests
    add no per-request cost (guide priority 9600).

    :param rules: e.g. ``[ManagedRule("RuleGroupName", vendor_name="Vendor")]``.
    """

    DEFAULT_PRIORITY = 9600

    def __init__(self, scope: Construct, construct_id: str, *,
                 rules: Sequence[ManagedRule], **kwargs) -> None:
        super().__init__(scope, construct_id, rules=rules, **kwargs)


class BotControl(_ManagedRules):
    """Bot Control, near the end because of per-request charges (guide
    priority 9700). Give it a ``scope_down_statement`` -- it bills every
    request it inspects; synth warns without one."""

    DEFAULT_PRIORITY = 9700

    def __init__(self, scope: Construct, construct_id: str, *,
                 rule: ManagedRule = ManagedRule(
                     "AWSManagedRulesBotControlRuleSet",
                     config=[{"AWSManagedRulesBotControlRuleSet": {"InspectionLevel": "COMMON"}}]),
                 **kwargs) -> None:
        super().__init__(scope, construct_id, rules=[rule], **kwargs)
        if rule.scope_down_statement is None:
            Annotations.of(self).add_warning_v2(
                "NsmBestPractices:BotControlScopeDown",
                f"{construct_id} has no scope_down_statement: Bot Control bills every "
                "request it inspects.")


class FraudControl(_ManagedRules):
    """Account Takeover / Account Creation Fraud Prevention for one
    application's login and sign-up pages, last because of the highest
    per-request charges (guide priority 9800).

    :param application: tags default to ``{"application": application}``.
    :param rules: ``AWSManagedRulesATPRuleSet`` / ``AWSManagedRulesACFPRuleSet``
        with their ``config`` (login / registration paths, payload fields).
    """

    DEFAULT_PRIORITY = 9800

    def __init__(self, scope: Construct, construct_id: str, *, application: str,
                 rules: Sequence[ManagedRule], tags: Optional[Mapping[str, str]] = None,
                 **kwargs) -> None:
        super().__init__(scope, construct_id, rules=rules,
                         tags=tags or {"application": application}, **kwargs)


# -- Shield Advanced -----------------------------------------------------------

class ShieldAdvanced(NsmPolicyConstruct):
    """Shield Advanced protection for the Shield-protectable resources in
    scope (needs an active Shield Advanced subscription). Shield Advanced
    policies have their own priority space, so it shares 10 with AntiDDoS."""

    DEFAULT_PRIORITY = 10
    FIREWALL_TYPE = "SHIELD_ADVANCED"

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self._reserve_blocks()
        for env, waf_scope, tag in self._copies():
            scopes = self._scope_arns(env, waf_scope, shield=True)
            if scopes:
                self._policy(Construct(self, tag.replace("-", "")), f"{self._label}-{tag}",
                             self.priority + self._slot(env, waf_scope), [], scopes)


# -- configuration -------------------------------------------------------------

class WafS3Logging(NsmPolicyConstruct):
    """Settings security mandates on every web ACL -- WAF logging to one
    central S3 bucket (guide priority 20, CONFIGURATION only).

    :param bucket_name: an existing bucket in this stack's account and region,
        named ``aws-waf-logs-...``, that lets ``delivery.logs.amazonaws.com``
        write from every in-scope account; ``None`` = create one (retained),
        ``aws-waf-logs-<account>-<region>-<suffix>``, where the suffix comes from
        the stack ID, so it holds across updates but differs after a
        destroy + deploy (the retained bucket keeps the old name).
    :param organization_id: lets a created bucket accept logs from the whole
        organization; needed when a scope's account filter isn't an include
        list, as with the default scope.
    :param logging_configuration: other ``LoggingConfiguration`` fields (WAF
        API JSON); default redacts the ``authorization`` header.
    """

    DEFAULT_PRIORITY = 20

    def __init__(self, scope: Construct, construct_id: str, *,
                 bucket_name: Optional[str] = None, organization_id: Optional[str] = None,
                 logging_configuration: Optional[Mapping] = None, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if logging_configuration is None:
            logging_configuration = {
                "RedactedFields": [{"SingleHeader": {"Name": "authorization"}}]}
        if "LogDestinationConfigs" in logging_configuration:
            raise ValueError("LogDestinationConfigs is derived from the bucket; don't set it.")
        #: The log bucket, when this construct created it.
        self.bucket: Optional[s3.Bucket] = None
        if bucket_name is not None:
            if not bucket_name.startswith(_VENDED_LOG_BUCKET_PREFIX):
                raise ValueError(f"bucket_name {bucket_name!r} must start with "
                                 f"{_VENDED_LOG_BUCKET_PREFIX!r} for WAF vended-log delivery.")
            arn = f"arn:{Aws.PARTITION}:s3:::{bucket_name}"
        else:
            arn = self._create_bucket(organization_id).bucket_arn
        self._configuration_policy({"LoggingConfiguration": {
            **logging_configuration, "LogDestinationConfigs": [arn]}})

    def _create_bucket(self, organization_id) -> s3.Bucket:
        if organization_id:
            sources = [("Org", {"StringEquals": {"aws:SourceOrgID": organization_id}})]
        else:
            found = self._account_sources()
            if found is None:
                raise ValueError(f"{self.node.id}: a scope's account filter isn't an "
                                 "include list (e.g. the default org-wide scope), so the "
                                 "log bucket can't name its accounts; pass "
                                 "organization_id= or bucket_name=.")
            accounts, ous = found
            sources = [("Accounts", {"StringEquals": {
                "aws:SourceAccount": [Aws.ACCOUNT_ID] + accounts}})]
            if ous:
                sources.append(("OUs", {"ForAnyValue:StringLike": {
                    "aws:SourceOrgPaths": [f"*/{ou}/*" for ou in ous]}}))
        # NSM needs the bucket in this (the administrator) account, and WAF in
        # the web ACL's region -- i.e. this stack's. The suffix is the first
        # block of the stack ID's UUID (arn:...:stack/<name>/<uuid>).
        suffix = Fn.select(0, Fn.split("-", Fn.select(2, Fn.split("/", Aws.STACK_ID))))
        bucket = s3.Bucket(
            self, "LogBucket",
            bucket_name=f"{_VENDED_LOG_BUCKET_PREFIX}{Aws.ACCOUNT_ID}-{Aws.REGION}-{suffix}",
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            versioned=True,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
            # Delivered logs are evidence; never delete them with the stack.
            removal_policy=RemovalPolicy.RETAIN,
        )
        for sid, conditions in sources:
            for action, resource, prefix in (
                    ("s3:GetBucketAcl", bucket.bucket_arn, "AWSLogDeliveryAclCheck"),
                    ("s3:PutObject", bucket.arn_for_objects("AWSLogs/*"), "AWSLogDeliveryWrite")):
                bucket.add_to_resource_policy(iam.PolicyStatement(
                    sid=f"{prefix}{sid}",
                    principals=[iam.ServicePrincipal("delivery.logs.amazonaws.com")],
                    actions=[action], resources=[resource], conditions=conditions))
        self.bucket = bucket
        return bucket


class WafDefaults(NsmPolicyConstruct):
    """Web ACL default action, visibility config and other settings with
    application considerations; a fallback any more specific policy can
    override (guide priority 10000, CONFIGURATION only).

    :param fields: web ACL fields (WAF API JSON), e.g. ``TokenDomains``;
        default ``DefaultAction`` Allow + ``VisibilityConfig``.
    """

    DEFAULT_PRIORITY = 10000

    def __init__(self, scope: Construct, construct_id: str, *,
                 fields: Optional[Mapping[str, object]] = None, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        fields = dict(fields) if fields is not None else {
            "DefaultAction": {"Allow": {}}, "VisibilityConfig": visibility(self._label)}
        if not fields:
            raise ValueError(f"{construct_id} needs fields.")
        if "LoggingConfiguration" in fields:
            raise ValueError("set WAF logging with WafS3Logging, not WafDefaults.")
        self._configuration_policy(fields)


# -- custom rule groups --------------------------------------------------------

class _IpSets(NsmPolicyConstruct):
    def _ip_set_rules(self, container, waf_scope, action, ipv4, ipv6, prefix=""):
        """One rule per IP version referencing its IP sets (<= 10,000 CIDRs
        each); returns ``(rules, WCU)`` at 1 WCU per IP set reference."""
        rules, capacity = [], 0
        for version, sets in sorted(_ip_sets(self, container, waf_scope, ipv4, ipv6, prefix).items()):
            refs = [{"IPSetReferenceStatement": {"Arn": s.attr_arn}} for s in sets]
            rules.append(_rule(f"{action}IPv{version}", action, _any_of(refs)))
            capacity += len(refs)
        return rules, capacity


class IpAllowBlockList(_IpSets):
    """Your own IP allow and block lists (guide priority 30, after Anti-DDoS).
    Allowed CIDRs skip every later rule -- use sparingly; blocked CIDRs are
    denied outright. Block rules come first, so a CIDR on both lists is
    blocked. Give it either list or both.

    :param allow_ipv4: / ``allow_ipv6``: trusted CIDRs to allow.
    :param block_ipv4: / ``block_ipv6``: CIDRs to block.
    """

    DEFAULT_PRIORITY = 30

    def __init__(self, scope: Construct, construct_id: str, *,
                 allow_ipv4: Sequence[str] = (), allow_ipv6: Sequence[str] = (),
                 block_ipv4: Sequence[str] = (), block_ipv6: Sequence[str] = (),
                 **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if not (allow_ipv4 or allow_ipv6 or block_ipv4 or block_ipv6):
            raise ValueError(f"{construct_id} needs allow_ and/or block_ ipv4/ipv6 CIDRs.")
        self._reserve_blocks()

        def build(container, waf_scope):
            rules, capacity = [], 0
            for action, v4, v6 in (("Block", block_ipv4, block_ipv6),
                                   ("Allow", allow_ipv4, allow_ipv6)):
                r, c = self._ip_set_rules(container, waf_scope, action, v4, v6, action)
                rules += r
                capacity += c
            return rules, capacity
        self._rule_group_policy(build)


class ThreatIntel(_IpSets):
    """Threat intelligence blocked on every in-scope resource (guide priority
    40): CIDRs, JA3 / JA4 TLS fingerprints, and any other rules.

    :param rules: more CloudFormation ``Rule`` JSON (no ``Priority``).
    :param rules_capacity: WCU of ``rules``; required with ``rules``.
    """

    DEFAULT_PRIORITY = 40

    def __init__(self, scope: Construct, construct_id: str, *,
                 ipv4: Sequence[str] = (), ipv6: Sequence[str] = (),
                 ja3_fingerprints: Sequence[str] = (), ja4_fingerprints: Sequence[str] = (),
                 rules: Sequence[dict] = (), rules_capacity: Optional[int] = None,
                 **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if rules and not rules_capacity:
            raise ValueError(f"{construct_id}: rules need rules_capacity (their WCU).")
        if not (ipv4 or ipv6 or ja3_fingerprints or ja4_fingerprints or rules):
            raise ValueError(f"{construct_id} needs CIDRs, fingerprints and/or rules.")
        self._reserve_blocks()

        def build(container, waf_scope):
            group_rules, capacity = self._ip_set_rules(container, waf_scope, "Block",
                                                       ipv4, ipv6)
            for field_name, fingerprints in (("JA3Fingerprint", ja3_fingerprints),
                                             ("JA4Fingerprint", ja4_fingerprints)):
                if fingerprints:
                    group_rules.append(_rule(f"Block{field_name}", "Block", _any_of([{
                        "ByteMatchStatement": {
                            "SearchString": fp,
                            "FieldToMatch": {field_name: {"FallbackBehavior": "NO_MATCH"}},
                            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
                            "PositionalConstraint": "EXACTLY",
                        }} for fp in fingerprints])))
                    capacity += 2 * len(fingerprints)  # EXACTLY string match: 2 WCU
            return group_rules + list(rules), capacity + (rules_capacity or 0)
        self._rule_group_policy(build)


class GeoBlocking(NsmPolicyConstruct):
    """Blocks ``blocked_countries``, or every country not in
    ``allowed_countries`` (ISO 3166 alpha-2; set exactly one) -- before content
    inspection (guide priority 60)."""

    DEFAULT_PRIORITY = 60

    def __init__(self, scope: Construct, construct_id: str, *,
                 blocked_countries: Sequence[str] = (), allowed_countries: Sequence[str] = (),
                 **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if bool(blocked_countries) == bool(allowed_countries):
            raise ValueError(f"{construct_id} needs exactly one of blocked_countries and "
                             "allowed_countries.")
        codes = list(blocked_countries or allowed_countries)
        bad = [c for c in codes if not _COUNTRY.match(str(c))]
        if bad:
            raise ValueError(f"{construct_id}: {bad} aren't ISO 3166 alpha-2 country codes.")
        geo = {"GeoMatchStatement": {"CountryCodes": codes}}
        rule = (_rule("BlockNotAllowedCountries", "Block", {"NotStatement": {"Statement": geo}})
                if allowed_countries else _rule("BlockCountries", "Block", geo))
        self._reserve_blocks()
        self._rule_group_policy(lambda c, waf_scope: ([rule], 1))


class RateLimit(NsmPolicyConstruct):
    """High-bar blanket rate limit across all requests, before the more
    expensive rules (guide priority 70).

    :param limit: requests per ``evaluation_window_sec`` per aggregate key
        (default 10,000 per 5 minutes per IP).
    :param aggregate_key_type: ``IP``, or ``FORWARDED_IP`` with
        ``forwarded_ip_config`` (CloudFormation JSON).
    :param action: ``Block`` | ``Count`` | ``Challenge`` | ``Captcha``.
    :param scope_down_statement: CloudFormation JSON; requires ``capacity``.
    :param capacity: WCU; ``None`` = 2 (no scope-down).
    """

    DEFAULT_PRIORITY = 70

    def __init__(self, scope: Construct, construct_id: str, *, limit: int = 10000,
                 evaluation_window_sec: int = 300, aggregate_key_type: str = "IP",
                 forwarded_ip_config: Optional[dict] = None, action: str = "Block",
                 scope_down_statement: Optional[dict] = None, capacity: Optional[int] = None,
                 **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if not 10 <= limit <= 2_000_000_000:
            raise ValueError(f"{construct_id}: limit must be 10 - 2,000,000,000, got {limit}.")
        if evaluation_window_sec not in _RATE_WINDOWS:
            raise ValueError(f"{construct_id}: evaluation_window_sec must be one of "
                             f"{_RATE_WINDOWS}, got {evaluation_window_sec}.")
        if action not in _RATE_ACTIONS:
            raise ValueError(f"{construct_id}: action must be one of {_RATE_ACTIONS}, "
                             f"got {action!r}.")
        if aggregate_key_type not in ("IP", "FORWARDED_IP"):
            raise ValueError(f"{construct_id}: aggregate_key_type must be IP or FORWARDED_IP.")
        if (aggregate_key_type == "FORWARDED_IP") != (forwarded_ip_config is not None):
            raise ValueError(f"{construct_id}: forwarded_ip_config is required with, and "
                             "only with, aggregate_key_type FORWARDED_IP.")
        if scope_down_statement is not None and capacity is None:
            raise ValueError(f"{construct_id}: scope_down_statement needs capacity (WCU).")
        statement = {"Limit": limit, "EvaluationWindowSec": evaluation_window_sec,
                     "AggregateKeyType": aggregate_key_type}
        if forwarded_ip_config is not None:
            statement["ForwardedIPConfig"] = forwarded_ip_config
        if scope_down_statement is not None:
            statement["ScopeDownStatement"] = scope_down_statement
        rule = _rule("BlanketRateLimit", action, {"RateBasedStatement": statement})
        self._reserve_blocks()
        self._rule_group_policy(lambda c, waf_scope: ([rule], capacity or 2))


class ApplicationExceptions(NsmPolicyConstruct):
    """One application's policy, owned by its team: exceptions to the AMR
    block constructs, then protections only it needs (guide priorities
    200-9499 -- give each application its own ``priority``, 4 apart).

    :param application: tags default to ``{"application": application}``.
    :param exceptions: ``{"labels": [<AMR label suffix>, ...], "statement":
        <CloudFormation Statement JSON>}`` -- matching requests get the
        exception labels (``Count`` + labels) and pass the block rules.
    :param rules: app-specific CloudFormation ``Rule`` JSON (no ``Priority``).
    :param capacity: WCU of the rule group (exceptions + rules).
    :param exception_label_prefix: must match the block constructs'.
    """

    DEFAULT_PRIORITY = 200

    def __init__(self, scope: Construct, construct_id: str, *, application: str,
                 capacity: int, exceptions: Sequence[Mapping] = (), rules: Sequence[dict] = (),
                 exception_label_prefix: str = "exception",
                 tags: Optional[Mapping[str, str]] = None, **kwargs) -> None:
        super().__init__(scope, construct_id, tags=tags or {"application": application},
                         **kwargs)
        if not (exceptions or rules):
            raise ValueError(f"{construct_id} needs exceptions and/or rules.")
        group_rules = []
        for i, exc in enumerate(exceptions):
            if not exc.get("labels") or "statement" not in exc:
                raise ValueError(f"{construct_id} exception {i} needs labels and statement.")
            # Count + label: the request continues, carrying the label the block
            # rules check.
            group_rules.append(_rule(
                sanitize(exc.get("name") or f"Exception-{i}"), "Count", exc["statement"],
                RuleLabels=[{"Name": exception_label(l, exception_label_prefix)}
                            for l in exc["labels"]]))
        group_rules.extend(rules)
        self._reserve_blocks()
        self._rule_group_policy(lambda c, waf_scope: (group_rules, capacity))
