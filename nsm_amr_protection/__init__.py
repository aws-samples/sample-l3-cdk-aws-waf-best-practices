"""L3 constructs for the AWS WAF recommended NSM design -- one per item of
https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/firewall-types/aws-waf/recommended-design/docs/

    from nsm_amr_protection import AntiDDoS, IpReputation, RateLimit

    AntiDDoS(stack, "AntiDDoS")         # every public-facing resource in the org
    IpReputation(stack, "IpReputation", prod_scopes=prod, dev_scopes=dev)

Or create them through one object that shares the scopes, name prefix, ...:

    waf_bp = WafBestPractices(stack, prod_scopes=prod, dev_scopes=dev)
    waf_bp.AntiDDoS()                   # same as AntiDDoS(stack, "AntiDDoS", ...)
    waf_bp.RateLimit(limit=2000)

    # Or one stack per region (CloudFront only in us-east-1):
    waf_bp = WafBestPractices(app, "WafStack", regions=["us-east-1", "eu-west-1"],
                              prod_scopes=Accounts(...), dev_scopes=Accounts(...))

Each defaults to the guide's priority and the best-practice scope; pass
``prod_scopes`` + ``dev_scopes`` (lists of native ``nsm.CfnScope``, e.g. from
``Accounts.scopes``) and ``tags`` to target other resources.

AMR rule names/labels are read from the bundled ``data/`` files. Fetch them
once (and whenever you want newer AMR versions) with WAF read access:

    python -m nsm_amr_protection.fetch_amr_data \\
        AWSManagedRulesCommonRuleSet AWSManagedRulesSQLiRuleSet
"""

_EXPORTS = {
    "app_exception": ["AppException"],
    "_base": ["Accounts", "ManagedRule", "NsmPolicyConstruct", "SHIELD_RESOURCE_TYPES",
              "default_scopes", "public_alb_selection", "public_facing_resources"],
    "construct": ["AmrBlockWithExceptions", "AmrProtection", "AmrSpec", "AmrsInCount",
                  "exception_label"],
    "best_practices": ["ANTI_DDOS_RULE", "AntiDDoS", "ApplicationExceptions", "BotControl",
                       "FraudControl", "GeoBlocking", "IpAllowBlockList", "IpReputation",
                       "PartnerManagedRules", "RateLimit", "ShieldAdvanced", "ThreatIntel",
                       "WafDefaults", "WafS3Logging"],
    "waf_best_practices": ["WafBestPractices"],
    # Quick, easy-to-use NSM objects -- add new helpers to quick_nsm_objects.py.
    "quick_nsm_objects": ["PublicFacingScope"],
}
__all__ = sorted(name for names in _EXPORTS.values() for name in names)


def __getattr__(name):
    # Lazy so ``python -m nsm_amr_protection.fetch_amr_data`` runs without
    # loading aws_cdk (and its Node runtime) -- only boto3 is needed there.
    for module, names in _EXPORTS.items():
        if name in names:
            import importlib
            return getattr(importlib.import_module(f".{module}", __name__), name)
    raise AttributeError(name)
