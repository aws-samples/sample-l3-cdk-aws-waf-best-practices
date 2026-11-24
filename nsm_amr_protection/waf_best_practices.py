"""One entry point for every construct of the recommended design, sharing its
settings (scopes, name prefix, ...) -- in one stack, or in one stack per region:

    waf_bp = WafBestPractices(app, "WafStack", regions=["us-east-1", "eu-west-1"],
                              prod_scopes=Accounts(organizational_units=["ou-..."]),
                              dev_scopes=Accounts(organizational_units=["ou-..."]),
                              name_prefix="BestPractices-")
    waf_bp.AntiDDoS()
    waf_bp.RateLimit(limit=2000)

``waf_bp.AntiDDoS(**kwargs)`` is ``AntiDDoS(stack, "AntiDDoS", <shared
settings>, **kwargs)`` in each stack -- kwargs override the shared settings. A
kwarg (or shared setting) given as a function is called with each stack, for
values that differ per region, e.g. ``bucket_name=lambda stack:
f"aws-waf-logs-...-{stack.region}"``. Each method takes an optional
``construct_id`` (default: the construct's class name); give one when creating
a construct more than once, e.g. per application.

Every region gets the same configuration; for a region that needs a different
one, create the constructs in its stack (``waf_bp.stacks[region]``) yourself.

CloudFront is handled per region: CLOUDFRONT WAF resources only exist in
us-east-1, so only the us-east-1 stack gets CloudFront scopes and policies --
from ``Accounts`` scopes, the default scopes, and the CloudFront part of an
``AppException`` scope JSON (an app whose scope is only CloudFront is left
out of the other regions). Without us-east-1 in ``regions``, CloudFront
distributions aren't protected (synth warns).
"""
import json
from typing import Mapping, Optional, Sequence, Union

from aws_cdk import Annotations, Environment, RemovalPolicy, Stack, Token
from aws_cdk import aws_networksecuritymanager as nsm
from constructs import Construct

from ._base import CLOUDFRONT_TYPE, Accounts, _member
from .app_exception import AppException
from .quick_nsm_objects import PublicFacingScope
from .best_practices import (AntiDDoS, ApplicationExceptions, BotControl, FraudControl,
                             GeoBlocking, IpAllowBlockList, IpReputation, PartnerManagedRules,
                             RateLimit, ShieldAdvanced, ThreatIntel,
                             WafDefaults, WafS3Logging)
from .construct import AmrBlockWithExceptions, AmrProtection, AmrsInCount

# AppException takes its own scope JSON and name prefix, so only these apply.
_APP_EXCEPTION_SETTINGS = ("removal_policy", "existing_web_acl_resolution")
_CLOUDFRONT_REGION = "us-east-1"
_ENV_TAG = {"prod": "Prod", "dev": "Dev"}

Scopes = Union[Sequence[nsm.CfnScope], Accounts, PublicFacingScope]


def _has_cloudfront(stack: Stack) -> bool:
    return not Token.is_unresolved(stack.region) and stack.region == _CLOUDFRONT_REGION


class WafBestPractices:
    """Creates the recommended-design constructs with shared settings, in
    ``scope`` (a stack) or, with ``regions``, in one stack per region. Settings
    left as ``None`` fall back to each construct's default.

    :param scope: the stack to create the constructs in; with ``regions``, the
        app (or stage) to create the stacks in.
    :param stack_id: with ``regions``: stacks are ``<stack_id>-<region>``.
    :param regions: one stack per region, all with the same configuration.
    :param account: with ``regions``: the stacks' account; ``None`` =
        environment-agnostic account.
    :param stack_props: with ``regions``: more ``Stack`` kwargs, e.g.
        ``termination_protection``.
    :param prod_scopes / dev_scopes: ``Accounts`` or ``PublicFacingScope`` (NSM
        scopes over their public-facing resources are created in each stack), or -- one stack only -- lists of ``nsm.CfnScope``.
    :param tags / name_prefix / removal_policy / existing_web_acl_resolution:
        see ``NsmPolicyConstruct``.

    With ``regions``, each method returns ``{region: construct}`` (regions an
    ``AppException`` doesn't apply to left out); otherwise the construct.
    """

    def __init__(
        self,
        scope: Construct,
        stack_id: Optional[str] = None,
        *,
        regions: Optional[Sequence[str]] = None,
        account: Optional[str] = None,
        stack_props: Optional[Mapping] = None,
        prod_scopes: Optional[Scopes] = None,
        dev_scopes: Optional[Scopes] = None,
        tags: Optional[Mapping[str, str]] = None,
        name_prefix: Optional[str] = None,
        removal_policy: Optional[RemovalPolicy] = None,
        existing_web_acl_resolution: Optional[str] = None,
    ) -> None:
        self.multi_region = regions is not None
        if self.multi_region:
            if not regions or len(set(regions)) != len(regions):
                raise ValueError("regions needs one or more distinct regions.")
            if not stack_id:
                raise ValueError("regions needs a stack_id (stacks are <stack_id>-<region>).")
            #: The stack of each region.
            self.stacks: dict[str, Stack] = {
                region: Stack(scope, f"{stack_id}-{region}",
                              env=Environment(account=account, region=region),
                              **(stack_props or {}))
                for region in regions}
            if _CLOUDFRONT_REGION not in regions:
                Annotations.of(next(iter(self.stacks.values()))).add_warning_v2(
                    "WafBestPractices:NoCloudFront",
                    f"regions doesn't include {_CLOUDFRONT_REGION}, so CloudFront "
                    "distributions aren't protected.")
        else:
            if stack_id is not None or account is not None or stack_props is not None:
                raise ValueError("stack_id, account and stack_props need regions.")
            stack = Stack.of(scope)
            self.stacks = {stack.region: stack}
        self.scope = scope
        self.settings = {k: v for k, v in {
            "prod_scopes": prod_scopes,
            "dev_scopes": dev_scopes,
            "tags": tags,
            "name_prefix": name_prefix,
            "removal_policy": removal_policy,
            "existing_web_acl_resolution": existing_web_acl_resolution,
        }.items() if v is not None}
        # Accounts -> their scopes in each stack, created once.
        for env in _ENV_TAG:
            accounts = self.settings.get(f"{env}_scopes")
            if isinstance(accounts, Accounts):
                self.settings[f"{env}_scopes"] = self._accounts_scopes(env, accounts)
            elif isinstance(accounts, PublicFacingScope):
                self.settings[f"{env}_scopes"] = self._public_facing_scopes(env, accounts)
            elif accounts is not None and self.multi_region and not callable(accounts):
                raise ValueError(f"with regions, {env}_scopes must be Accounts (or a "
                                 "function of the stack); CfnScopes belong to one stack.")

    def _public_facing_scopes(self, env: str, spec: PublicFacingScope):
        default_name = f"{self.settings.get('name_prefix', '')}{_ENV_TAG[env]}"
        scopes = {region: spec.create(stack, f"{_ENV_TAG[env]}Scope",
                                      include_cloudfront=_has_cloudfront(stack),
                                      default_scope_name=default_name).scopes
                  for region, stack in self.stacks.items()}
        return lambda stack: scopes[stack.region]

    def _accounts_scopes(self, env: str, accounts: Accounts):
        name = accounts.name or f"{self.settings.get('name_prefix', '')}{_ENV_TAG[env]}"
        scopes = {region: accounts.scopes(stack, f"{_ENV_TAG[env]}Scope", name,
                                          include_cloudfront=_has_cloudfront(stack))
                  for region, stack in self.stacks.items()}
        return lambda stack: scopes[stack.region]

    def _create(self, cls, construct_id, kwargs, settings=None):
        shared = {k: v for k, v in self.settings.items() if settings is None or k in settings}
        created = {}
        for region, stack in self.stacks.items():
            args = {k: v(stack) if callable(v) else v for k, v in {**shared, **kwargs}.items()}
            if cls is AppException and not _has_cloudfront(stack):
                args["scope"] = self._without_cloudfront(args.get("scope"))
                if args["scope"] is None:
                    continue
            created[region] = cls(stack, construct_id or cls.__name__, **args)
        return created if self.multi_region else created.get(next(iter(self.stacks)))

    def _without_cloudfront(self, scope):
        """AppException scope JSON without CloudFront distributions; ``None``
        if that leaves nothing (multiple regions) -- with one stack, AppException
        reports the CloudFront scope itself."""
        config = json.loads(scope) if isinstance(scope, str) else scope
        if not isinstance(config, Mapping):
            return scope
        key = "ResourceScopes" if "ResourceScopes" in config else "resourceScopes"
        resources = _member(config, "resourceScopes") or {}
        if CLOUDFRONT_TYPE not in resources:
            return scope
        regional = {t: s for t, s in resources.items() if t != CLOUDFRONT_TYPE}
        if not regional:
            return None if self.multi_region else scope
        return {**config, key: regional}

    # --- In guide priority order -----------------------------------------------
    def AntiDDoS(self, construct_id: Optional[str] = None, **kwargs) -> AntiDDoS:
        return self._create(AntiDDoS, construct_id, kwargs)

    def ShieldAdvanced(self, construct_id: Optional[str] = None, **kwargs) -> ShieldAdvanced:
        return self._create(ShieldAdvanced, construct_id, kwargs)

    def WafS3Logging(self, construct_id: Optional[str] = None, **kwargs) -> WafS3Logging:
        return self._create(WafS3Logging, construct_id, kwargs)

    def IpAllowBlockList(self, construct_id: Optional[str] = None, **kwargs) -> IpAllowBlockList:
        return self._create(IpAllowBlockList, construct_id, kwargs)

    def ThreatIntel(self, construct_id: Optional[str] = None, **kwargs) -> ThreatIntel:
        return self._create(ThreatIntel, construct_id, kwargs)

    def IpReputation(self, construct_id: Optional[str] = None, **kwargs) -> IpReputation:
        return self._create(IpReputation, construct_id, kwargs)

    def GeoBlocking(self, construct_id: Optional[str] = None, **kwargs) -> GeoBlocking:
        return self._create(GeoBlocking, construct_id, kwargs)

    def RateLimit(self, construct_id: Optional[str] = None, **kwargs) -> RateLimit:
        return self._create(RateLimit, construct_id, kwargs)

    def AmrProtection(self, construct_id: Optional[str] = None, **kwargs) -> AmrProtection:
        return self._create(AmrProtection, construct_id, kwargs)

    def AmrsInCount(self, construct_id: Optional[str] = None, **kwargs) -> AmrsInCount:
        return self._create(AmrsInCount, construct_id, kwargs)

    def ApplicationExceptions(self, construct_id: Optional[str] = None,
                              **kwargs) -> ApplicationExceptions:
        return self._create(ApplicationExceptions, construct_id, kwargs)

    def AppException(self, construct_id: Optional[str] = None, **kwargs) -> AppException:
        return self._create(AppException, construct_id, kwargs, _APP_EXCEPTION_SETTINGS)

    def AmrBlockWithExceptions(self, construct_id: Optional[str] = None,
                               **kwargs) -> AmrBlockWithExceptions:
        return self._create(AmrBlockWithExceptions, construct_id, kwargs)

    def PartnerManagedRules(self, construct_id: Optional[str] = None,
                            **kwargs) -> PartnerManagedRules:
        return self._create(PartnerManagedRules, construct_id, kwargs)

    def BotControl(self, construct_id: Optional[str] = None, **kwargs) -> BotControl:
        return self._create(BotControl, construct_id, kwargs)

    def FraudControl(self, construct_id: Optional[str] = None, **kwargs) -> FraudControl:
        return self._create(FraudControl, construct_id, kwargs)

    def WafDefaults(self, construct_id: Optional[str] = None, **kwargs) -> WafDefaults:
        return self._create(WafDefaults, construct_id, kwargs)
