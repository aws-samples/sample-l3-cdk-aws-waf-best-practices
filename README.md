# nsm-amr-protection

An [AWS CDK](https://aws.amazon.com/cdk/) L3 construct (Python) that enforces
[AWS WAF managed rule groups](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups.html)
(AMRs) across your organization with
[AWS Network Security Manager](https://docs.aws.amazon.com/network-security-manager/latest/devguide/what-is.html)
(NSM).

You list the AMRs you want and the AMR labels you want blocked. The construct
creates the WAF rule groups, NSM rules, NSM policies, and NSM deployments that
roll them out to your NSM scopes, for regional resources (Application Load
Balancers, API Gateway stages), Amazon CloudFront distributions, or both.

## Benefits

- **AWS WAF best practices with minimal code.** One construct per item of the
  [AWS WAF recommended design](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/firewall-types/aws-waf/recommended-design/docs/)
  (Anti-DDoS, logging, IP reputation, rate limiting, AMRs, application
  exceptions, defaults), each at its recommended priority and scope, in a few lines of code. Every setting is still overridable, so you can
  customize any construct fully.
- **[Label-based exceptions](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/firewall-types/aws-waf/label-based-exceptions/docs/), set up for you.** AMRs run in count mode and only
  add labels. The construct creates the block rules that act on those labels,
  each with an exception label that exempts a request, so you block per label
  instead of per rule and never edit the managed rule group.
- **Centralized deployment with [AWS Network Security Manager (NSM)](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/).** [Policies](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/policies/docs/)
  and [deployments](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/deployments/docs/) roll out to your [NSM scopes](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/scopes/docs/) across the organization, with
  separate prod and dev scopes.
- **Managed rule version increments over time.** Pin a different AMR version
  for dev and prod: test the new version in dev, then promote it to prod by
  changing one value. Pinned versions never change underneath you.
- **Multi-region from one configuration.** Define the configuration once and the
  construct deploys it to every region, and handles the CloudFront
  (us-east-1) case automatically.
- **Application exceptions in the right place.** App teams add custom
  exception rules that grant an exception to an AMR rule. The construct places
  them between the existing policies, at reserved [policy priorities](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/policy-priority/docs/), so they take effect
  before the AMR block rules without renumbering anything.

## How it works

For each AMR you specify, the construct creates:

1. **A count rule.** An NSM `INSPECTION` rule that runs the AMR with every one
   of its rules overridden to **Count**. The AMR only adds labels to requests;
   it never blocks on its own.
2. **A block rule group** (only if you list `block_labels`). A WAF rule group
   with one rule per selected label:

   ```
   (request has the AMR label) AND NOT (request has exception:<label suffix>)  ->  Block
   ```

   wrapped in an NSM `INSPECTION` rule. To exempt traffic, add the
   `exception:<label suffix>` label in a rule that runs earlier (for example,
   `exception:NoUserAgent_Header`).

These rules are grouped into NSM policies, each with its own NSM deployment to
your scopes:

| Policy | Contents | Default priority |
|---|---|---|
| Shared (one) | Every `amrs` entry without its own `tags` or scopes: all count rules, then all block rule groups | 100 (count), 9500 (block) |
| Per AMR | Each `amrs` entry with its own `tags` or `prod_scopes` / `dev_scopes` (e.g. a use-case AMR): its own policy on those resources | 104, 108, ... / 9504, 9508, ... |

If you pass both `regional_scopes` and `cloudfront_scopes`, you get a full copy
of everything for each. Because NSM policy priorities must be unique per account
and Region, the copies share slots of four: prod REGIONAL, prod CLOUDFRONT, dev
REGIONAL, dev CLOUDFRONT (shared 100-103; per-AMR policy *i* at
`104 + 4i` + 0-3). Adding an AMR with its own tags, a CloudFront copy or
a dev copy later never renumbers existing policies.

## Requirements

- AWS CDK v2 (`aws-cdk-lib` 2.273.0 or later) and Python 3.9 or later.
- AWS Network Security Manager set up in the account you deploy to. As an
  organization administrator, every scope must include an `accountFilter`.
- **us-east-1** for any stack that uses `cloudfront_scopes`, because CloudFront
  WAF resources exist only in us-east-1.

## Install

This project isn't published to PyPI. Install it from GitHub, pinned to a
release tag:

```
# requirements.txt
aws-cdk-lib>=2.273.0,<3.0.0
constructs>=10.5.0,<11.0.0
nsm-amr-protection @ git+https://github.com/aws-samples/sample-l3-cdk-aws-waf-best-practices.git@v1.0.0
```

```bash
pip install -r requirements.txt
```

## Usage

A minimal app. `WafBestPractices` creates one stack per region and shares your
scopes and name prefix with every construct you add. With no scopes given, each
construct covers every internet-facing ALB, API Gateway stage and CloudFront
distribution in the organization.

```python
import os

import aws_cdk as cdk
from nsm_amr_protection import AmrSpec, PublicFacingScope, WafBestPractices

app = cdk.App()

waf_bp = WafBestPractices(
    app,
    "WafBestPractices",
    regions=["us-east-1", "us-east-2"],  # CloudFront WAF resources only exist in us-east-1
    account=os.getenv("CDK_DEFAULT_ACCOUNT"),
    prod_scopes=PublicFacingScope(scope_name="Prod", organizational_units=["ou-xxxx-xxxxxxxx"]),
    dev_scopes=PublicFacingScope(scope_name="Dev", organizational_units=["ou-xxxx-xxxxxxxx"]),
    name_prefix="NSM-WAF-",  # unique per deployment
)

waf_bp.AntiDDoS()        # priority 10
waf_bp.WafS3Logging()    # priority 20
waf_bp.IpReputation()    # priority 50
waf_bp.RateLimit()       # priority 70
waf_bp.AmrProtection(    # priorities 100 (count) / 9500 (block)
    amrs=[
        AmrSpec("AWSManagedRulesCommonRuleSet", prod_version="Version_1.22",
                dev_version="Version_1.22", block_labels=["NoUserAgent_Header"]),
        AmrSpec("AWSManagedRulesKnownBadInputsRuleSet", prod_version="Version_1.25",
                dev_version="Version_1.25"),  # count only
        # Own policy, only on resources tagged php-app = true.
        AmrSpec("AWSManagedRulesPHPRuleSet", prod_version="Version_2.5",
                dev_version="Version_2.5", tags={"php-app": "true"}),
    ],
)
waf_bp.WafDefaults()     # priority 10000

app.synth()
```

A complete, deployable example is in [`examples/customer_app`](examples/customer_app).

### `AmrSpec`

| Field | Description |
|---|---|
| `name` | AMR name, for example `AWSManagedRulesCommonRuleSet`. |
| `version` | Version to pin, for example `Version_1.22`. `None` pins the default version recorded in the bundled data at synth time. |
| `block_labels` | Label **suffixes** to block: the part after the AMR's label namespace, for example `NoUserAgent_Header` or `signal:automated_browser`. Matched at a `:` boundary. Synth fails, listing the available suffixes, if one doesn't match. Empty means count only. |
| `tags` | Optional `{key: value}`. The AMR deploys only to resources carrying all of them, in its own policy. |
| `prod_scopes` / `dev_scopes` | Optional fully custom NSM scopes for this AMR per environment. Not combinable with `tags`. |
| `config` | `ManagedRuleGroupConfigs` (WAF API JSON). Required for configurable AMRs such as Bot Control, ATP, ACFP, and Anti-DDoS. |

### `AmrProtection` parameters

| Parameter | Default | Description |
|---|---|---|
| `amrs` | required | The AMRs. Those with their own `tags` or `prod_scopes` / `dev_scopes` each get their own policy on those resources; the rest share one. |
| `regional_scopes` | `()` | NSM scopes (`CfnScope` or scope ARN) for the REGIONAL copy. |
| `cloudfront_scopes` | `()` | NSM scopes for the CLOUDFRONT copy (stack must be in us-east-1). |
| `dev_regional_scopes` | `()` | NSM scopes for the dev REGIONAL copy; AMRs use `dev_version` (else `prod_version`). |
| `dev_cloudfront_scopes` | `()` | NSM scopes for the dev CLOUDFRONT copy (stack must be in us-east-1). |
| `baseline_priority` | `50` | NSM priority of the prod REGIONAL baseline policy (prod CLOUDFRONT +1, dev REGIONAL +2, dev CLOUDFRONT +3). |
| `name_prefix` | `""` | Prepended to every WAF and NSM resource name. NSM names are unique per account and Region, so give each instance its own prefix. |
| `exception_label_prefix` | `"exception"` | Namespace of the label that exempts a request from a block rule. |
| `existing_web_acl_resolution` | `"RETROFIT"` | What NSM does with a resource that already has your own web ACL: `RETROFIT` adds the rule groups to it, `OVERRIDE_ASSOCIATION` replaces it with an NSM-managed web ACL, `NO_REMEDIATION` leaves it unchanged and unprotected. |
| `removal_policy` | `None` | Applied to every resource created except WAF rule groups, which are always `RETAIN`. `None` keeps the CloudFormation default (delete) for the rest. |

The created resources are exposed as `construct.copies["REGIONAL" | "CLOUDFRONT" | "DEV_REGIONAL" | "DEV_CLOUDFRONT"]`,
each with `rule_groups`, `rules`, `policies`, and `deployments`.

## AMR data

To set every AMR rule to Count and to match labels, the construct needs each
AMR's rule names and labels. These are bundled in
[`nsm_amr_protection/data/`](nsm_amr_protection/data), one JSON file per AMR,
covering every available version in both the REGIONAL and CLOUDFRONT scopes.
Synth reads only these files and makes no AWS calls.

To pick up newer AMR versions or labels, update to a newer release tag. When
AWS retires an AMR version, it's removed from the data, and synth fails for any
`AmrSpec` still pinned to it, listing the versions that are available.

### Refreshing the data (maintainers)

```bash
pip install -e ".[fetch]"
python -m nsm_amr_protection.fetch_amr_data --all   # every AWS AMR, both scopes
python -m nsm_amr_protection.fetch_amr_data         # only AMRs already in data/
```

The script needs AWS credentials with `wafv2:ListAvailableManagedRuleGroups`,
`wafv2:ListAvailableManagedRuleGroupVersions`, and
`wafv2:DescribeManagedRuleGroup`. It mirrors WAF: new versions are added, and
versions or AMRs that WAF no longer offers are removed. Files are rewritten only
when their content changes, so the resulting diff shows exactly what changed.

#### Daily automated refresh

The [`refresh-amr-data`](.github/workflows/refresh-amr-data.yml) workflow runs
the script daily (and on demand) and opens or updates a pull request when the
data changes. It never pushes to `main`. To enable it:

1. In your AWS account, add GitHub as an IAM OIDC identity provider
   (`token.actions.githubusercontent.com`, audience `sts.amazonaws.com`).
2. Create an IAM role the workflow can assume, limited to this repository's
   `main` branch:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Principal": {"Federated": "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com"},
       "Action": "sts:AssumeRoleWithWebIdentity",
       "Condition": {
         "StringEquals": {
           "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
           "token.actions.githubusercontent.com:sub": "repo:aws-samples/sample-nsm-amr-protection:ref:refs/heads/main"
         }
       }
     }]
   }
   ```

   Attach a policy allowing only the three read-only WAF actions:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": [
         "wafv2:ListAvailableManagedRuleGroups",
         "wafv2:ListAvailableManagedRuleGroupVersions",
         "wafv2:DescribeManagedRuleGroup"
       ],
       "Resource": "*"
     }]
   }
   ```

3. In the repository settings, set the Actions variable `AMR_FETCH_ROLE_ARN`
   to the role's ARN, and allow GitHub Actions to create pull requests.

After merging a refresh PR, tag a new MINOR release so consumers can update.

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Notes

- NSM policies are created as raw `AWS::NetworkSecurityManager::Policy`
  resources, because `aws-cdk-lib` doesn't yet include a `CfnPolicy` L1 for NSM.
  Rules, scopes, and deployments use the native `aws_networksecuritymanager` L1s.
- Changing an AMR name, version, `name_prefix`, or construct ID changes resource
  names, which makes CloudFormation replace those resources.

## Further reading

AWS Security Services Best Practices guides:

- [AWS WAF](https://aws.github.io/aws-security-services-best-practices/guides/waf/): overview, with the sub-pages below
  - [Recommended WAF rule order](https://aws.github.io/aws-security-services-best-practices/guides/waf/recommended-waf-rule-order/docs/)
  - [AWS managed rules](https://aws.github.io/aws-security-services-best-practices/guides/waf/aws-managed-rules/docs/)
  - [Custom rules](https://aws.github.io/aws-security-services-best-practices/guides/waf/custom-rules/docs/)
  - [Bot management](https://aws.github.io/aws-security-services-best-practices/guides/waf/bot-management/docs/) and [fraud prevention](https://aws.github.io/aws-security-services-best-practices/guides/waf/fraud-prevention/docs/)
  - [WAF logging](https://aws.github.io/aws-security-services-best-practices/guides/waf/waf-logging/docs/) and [monitoring WAF rules](https://aws.github.io/aws-security-services-best-practices/guides/waf/monitoring-waf-rules/docs/)
  - [Operationalizing](https://aws.github.io/aws-security-services-best-practices/guides/waf/operationalizing/docs/)
- [Network Security Manager](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/): overview
  - [Prerequisites](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/prerequisites/docs/)
  - [AWS WAF in NSM](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/firewall-types/aws-waf/docs/), [recommended design](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/firewall-types/aws-waf/recommended-design/docs/), [label-based exceptions](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/firewall-types/aws-waf/label-based-exceptions/docs/) and [rule examples](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/firewall-types/aws-waf/rule-examples/docs/)
  - [Rules](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/rules/docs/), [templates](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/templates/docs/), [policies](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/policies/docs/), [policy priority](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/policy-priority/docs/), [scopes](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/scopes/docs/) and [deployments](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/deployments/docs/)
  - [Troubleshooting synchronization](https://aws.github.io/aws-security-services-best-practices/guides/network-security-manager/troubleshooting-synchronization/docs/)

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more
information.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
