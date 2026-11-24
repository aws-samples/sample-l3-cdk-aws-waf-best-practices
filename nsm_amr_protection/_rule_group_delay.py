"""A short wait between creating a WAF rule group and the NSM rule that
references it.

NSM's ``CreateRule`` can reject a rule group that WAF created moments earlier
("... has not been sequenced and cannot be associated or referenced"),
especially for CLOUDFRONT (global) rule groups. Every rule group the
constructs create gets a ``Custom::NsmRuleGroupDelay`` resource that depends on
the group, sleeps, and returns the group's ARN; the NSM rule references that
ARN, so CloudFormation orders it: rule group -> delay -> NSM rule. All delays
in a stack share one Lambda-backed provider.
"""

from aws_cdk import CustomResource, Duration, Stack
from aws_cdk import aws_lambda as lambda_
from aws_cdk import custom_resources as cr
from constructs import Construct

#: Seconds to wait after a rule group is created before NSM references it.
RULE_GROUP_DELAY_SECONDS = 30

_PROVIDER_ID = "NsmRuleGroupDelayProvider"
_HANDLER = '''
import time

def handler(event, context):
    props = event["ResourceProperties"]
    arn = props["RuleGroupArn"]
    if event["RequestType"] != "Delete":
        time.sleep(int(props["Seconds"]))
    return {"PhysicalResourceId": arn, "Data": {"Arn": arn}}
'''


def _provider(stack: Stack) -> cr.Provider:
    existing = stack.node.try_find_child(_PROVIDER_ID)
    if existing is not None:
        return existing
    handler = lambda_.Function(
        stack, f"{_PROVIDER_ID}Function",
        runtime=lambda_.Runtime.PYTHON_3_12, handler="index.handler",
        code=lambda_.Code.from_inline(_HANDLER),
        timeout=Duration.seconds(RULE_GROUP_DELAY_SECONDS + 60),
        description="Waits after a WAF rule group is created so NSM can reference it")
    return cr.Provider(stack, _PROVIDER_ID, on_event_handler=handler)


def delayed_rule_group_arn(scope: Construct, cid: str, group, seconds: int = None) -> str:
    """ARN of the WAF rule group ``group`` once ``seconds`` have passed since it
    was created; reference this, not ``group``'s own ARN, from NSM rules."""
    delay = CustomResource(
        scope, cid, service_token=_provider(Stack.of(scope)).service_token,
        resource_type="Custom::NsmRuleGroupDelay",
        properties={"RuleGroupArn": group.get_att("Arn").to_string(),
                    "Seconds": RULE_GROUP_DELAY_SECONDS if seconds is None else seconds})
    return delay.get_att_string("Arn")
