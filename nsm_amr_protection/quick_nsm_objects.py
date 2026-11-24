"""Quick, easy-to-use NSM objects. Add new helpers here and list their names in
``_EXPORTS`` in ``__init__.py``.

``PublicFacingScope``: NSM scopes over the public-facing resources of a set of
accounts and/or AWS Organizations OUs.

    from nsm_amr_protection import PublicFacingScope

    prod = PublicFacingScope(organizational_units=["ou-ab12-cdef3456"],
                             scope_name="Customer-Prod")

    # Pass it to WafBestPractices, which creates the scopes in each region's stack:
    WafBestPractices(app, "Waf", regions=[...], prod_scopes=prod, dev_scopes=dev)

    # Or create the scopes in a stack yourself:
    scopes = prod.create(stack, "Prod")
    scopes.regional_scope      # nsm.CfnScope: internet-facing ALBs + API Gateway stages
    scopes.cloudfront_scope    # nsm.CfnScope: CloudFront distributions

NSM can't mix REGIONAL and CLOUDFRONT resources in one scope, hence two scopes.
"""

import json
from dataclasses import dataclass
from typing import Optional, Sequence

from aws_cdk import aws_networksecuritymanager as nsm
from constructs import Construct

_ALB = "AWS::ElasticLoadBalancingV2::LoadBalancer::application"
_API_GATEWAY_STAGE = "AWS::ApiGateway::Stage"
_CLOUDFRONT = "AWS::CloudFront::Distribution"


class PublicFacingScopes(Construct):
    """The scopes of a ``PublicFacingScope`` in one stack; see
    ``PublicFacingScope.create``."""

    regional_scope: nsm.CfnScope
    #: ``None`` when created with ``include_cloudfront=False``.
    cloudfront_scope: Optional[nsm.CfnScope]

    def __init__(self, scope: Construct, construct_id: str, *, spec: "PublicFacingScope",
                 scope_name: str, include_cloudfront: bool = True) -> None:
        super().__init__(scope, construct_id)
        include = {}
        if spec.account_ids:
            include["accountIds"] = list(spec.account_ids)
        if spec.organizational_units:
            include["organizationalUnits"] = list(spec.organizational_units)
        account_filter = {"include": include}

        self.regional_scope = nsm.CfnScope(
            self, "Regional", scope_name=f"{scope_name}-Regional",
            scope_configuration=json.dumps({
                "accountFilter": account_filter,
                "resourceScopes": {
                    _ALB: {"include": {"expression": {"criteria": {
                        "albConfig": {"scheme": "internet-facing"}}}}},
                    _API_GATEWAY_STAGE: {"includeAll": True},
                },
            }))
        self.cloudfront_scope = None
        if include_cloudfront:
            self.cloudfront_scope = nsm.CfnScope(
                self, "CloudFront", scope_name=f"{scope_name}-CloudFront",
                scope_configuration=json.dumps({
                    "accountFilter": account_filter,
                    "resourceScopes": {_CLOUDFRONT: {"includeAll": True}},
                }))

    @property
    def scopes(self) -> list:
        """``[regional, cloudfront]`` (cloudfront left out if not created)."""
        return [s for s in (self.regional_scope, self.cloudfront_scope) if s]


@dataclass(frozen=True)
class PublicFacingScope:
    """A REGIONAL and a CLOUDFRONT NSM scope over the public-facing resources
    (internet-facing ALBs, API Gateway stages, CloudFront distributions) of
    some accounts and/or OUs.

    :param organizational_units: OU IDs, e.g. ``["ou-ab12-cdef3456"]``.
    :param account_ids: 12-digit account IDs as strings, e.g. ``["012345678901"]``.
    :param scope_name: scope names are ``<scope_name>-Regional`` and
        ``<scope_name>-CloudFront``; ``None`` = ``Public-Facing`` (or, passed to
        ``WafBestPractices``, its ``name_prefix`` + ``Prod`` / ``Dev``).
    """

    organizational_units: Sequence[str] = ()
    account_ids: Sequence[str] = ()
    scope_name: Optional[str] = None

    def __post_init__(self) -> None:
        if not (self.organizational_units or self.account_ids):
            raise ValueError(
                "PublicFacingScope needs organizational_units and/or account_ids.")

    def create(self, scope: Construct, construct_id: str, *,
               include_cloudfront: bool = True,
               default_scope_name: str = "Public-Facing") -> PublicFacingScopes:
        """Create the scopes in the stack of ``scope``; if ``construct_id``
        already exists there, return it."""
        existing = scope.node.try_find_child(construct_id)
        if existing is not None:
            return existing
        return PublicFacingScopes(
            scope, construct_id, spec=self, include_cloudfront=include_cloudfront,
            scope_name=self.scope_name or default_scope_name)
