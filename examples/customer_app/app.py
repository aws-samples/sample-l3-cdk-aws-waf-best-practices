#!/usr/bin/env python3
"""Example customer CDK app consuming the ``nsm_amr_protection`` L3 construct.

From this directory:

    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    cdk synth
    cdk deploy CustomerAmrProtectionStack

requirements.txt installs the construct from GitHub, pinned to a release tag.
The AMR rule/label data ships inside the package at that tag, so synth makes
no AWS calls. To pick up newer AMR versions or labels, bump the tag.
"""
import json
import os

import aws_cdk as cdk
from aws_cdk import aws_networksecuritymanager as nsm

from nsm_amr_protection import AmrProtection, AmrSpec

app = cdk.App()

# us-east-1 is required because this example also protects CloudFront.
stack = cdk.Stack(
    app,
    "CustomerAmrProtectionStack",
    env=cdk.Environment(account=os.getenv("CDK_DEFAULT_ACCOUNT"), region="us-east-1"),
)

# Scopes are the customer's own. accountFilter is required for an organization
# administrator (omit it for a single-account setup).
cloudfront_scope = nsm.CfnScope(
    stack,
    "CloudFrontScope",
    scope_name="customer-all-cloudfront",
    scope_configuration=json.dumps({
        "accountFilter": {"includeAll": {}},
        "resourceScopes": {"AWS::CloudFront::Distribution": {"includeAll": True}},
    }),
)
regional_scope = nsm.CfnScope(
    stack,
    "RegionalScope",
    scope_name="customer-all-alb-apigw",
    scope_configuration=json.dumps({
        "accountFilter": {"includeAll": {}},
        "resourceScopes": {
            "AWS::ElasticLoadBalancingV2::LoadBalancer::application": {"includeAll": True},
            "AWS::ApiGateway::Stage": {"includeAll": True},
        },
    }),
)

AmrProtection(
    stack,
    "AmrProtection",
    amrs=[
        AmrSpec("AWSManagedRulesCommonRuleSet", "Version_1.22",
                block_labels=["NoUserAgent_Header", "CrossSiteScripting_Body"]),
        AmrSpec("AWSManagedRulesKnownBadInputsRuleSet", "Version_1.26",
                block_labels=["Log4JRCE_Header"]),
        AmrSpec("AWSManagedRulesAmazonIpReputationList"),
        # Own policy, only on resources tagged sql-database = true.
        AmrSpec("AWSManagedRulesSQLiRuleSet", "Version_1.3",
                block_labels=["SQLi_Body", "SQLi_QueryArguments"],
                tags={"sql-database": "true"}),
    ],
    # CfnScope objects or existing scope ARNs (e.g. scopes owned by another stack).
    regional_scopes=[regional_scope],
    cloudfront_scopes=[cloudfront_scope],
    # Unique per instance: NSM names are unique per account and region.
    name_prefix="Customer-",
)

app.synth()
