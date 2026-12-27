"""What a place to look at is about, so that a person knows which look it needs.

The topic comes from the type of the block and the settings that changed. It says where to think
about a change, not how dangerous it is, and it never changes a decision.
"""

from __future__ import annotations

import re
from typing import Iterable

from blastradius.parser.blocks import Block
from blastradius.parser.local_modules import local_folder

PERMISSIONS, NETWORK, DATA, RUNS, MODULE, AWS, SETUP, FILES, OUTSIDE = (
    "permissions", "network", "data", "what runs", "module that is not read", "other AWS parts",
    "Terraform setup", "files", "not AWS")
# What decides who can do or reach something comes first, and what this tool does not check at all last.
ORDER = (PERMISSIONS, NETWORK, DATA, RUNS, MODULE, AWS, SETUP, FILES, OUTSIDE)

_TYPES = tuple((topic, re.compile(types)) for topic, types in (
    (PERMISSIONS, r"iam_\w+|kms_\w+|(?!(?:app)?autoscaling|default|cloudfront|dlm|ecr\w*_lifecycle|efs_backup|a?lb_|elb|load_balancer|network|route53|waf)"
                  r"\w+_(?:policy|policy_\w+|acl)|lambda(?:_layer_version)?_permission|ram_\w+|ssoadmin_\w+|"
                  r"identitystore_\w+|organizations_\w+|cognito_\w+|eks_access_\w+|s3_access_point|s3_bucket_ownership_controls|"
                  r"s3(?:_bucket|_account)_public_access_block|\w+_authorizer|lakeformation_\w+"),
    (NETWORK, r"security_group\w*|vpc\w*|default_\w+|subnet\w*|route\w*|network_\w+|internet_gateway\w*|nat_gateway|egress_\w+|"
              r"eip\w*|a?lb(?:_\w+)?|elb\w*|api_gateway\w*|apigatewayv2_\w+|cloudfront_\w+|wafv?2?_\w+|wafregional_\w+|shield_\w+|"
              r"acm_\w+|transit_\w+|elasticloadbalancing\w*|certificatemanager_\w+|dx_\w+|vpn_\w+|customer_gateway|globalaccelerator_\w+|service_discovery_\w+|"
              r"networkfirewall_\w+|managed_prefix_list\w*|prefix_list|client_vpn_\w+|\w+_gateway\w*|flow_log|lambda_function_url"),
    (DATA, r"s3_\w+|s3|db_\w+|rds_\w+|dynamodb_\w+|efs_\w+|fsx_\w+|ebs_\w+|volume_\w+|elasticache_\w+|memorydb_\w+|redshift\w*|"
           r"opensearch\w*|elasticsearch_\w+|docdb\w*|neptune_\w+|secretsmanager_\w+|ssm_parameter|backup_\w+|glacier_\w+|"
           r"ecr_\w+|ecrpublic_\w+|glue_\w+|athena_\w+|kinesis_\w+|msk_\w+|mq_\w+|sqs_\w+|sns_\w+|dms_\w+|datasync_\w+|"
           r"timestream\w*|keyspaces_\w+|qldb_\w+|cloudwatch_log_\w+|cloudtrail\w*"),
    (RUNS, r"instances?|spot_\w+|launch_\w+|autoscaling_\w+|appautoscaling_\w+|ami\w*|key_pair|lambda_\w+|ecs_\w+|eks_\w+|batch_\w+|"
           r"sfn_\w+|codebuild_\w+|codepipeline\w*|codedeploy_\w+|cloudwatch_event_\w+|scheduler_\w+|apprunner_\w+|"
           r"elastic_beanstalk_\w+|lightsail_\w+|sagemaker_\w+|emr\w*|ssm_\w+|imagebuilder_\w+|pipes_\w+"),
))
# A setting of any AWS resource can be about more than its type says.
_SETTINGS = tuple((topic, re.compile(rf"(?:{names})")) for topic, names in (
    (PERMISSIONS, r"(?:\w+_)?(?:role|role_arn|roles|principals?|grants?)|policy|policies|policy_arns?|(?:assume_role|inline|resource|"
                  r"access|managed|repository|redrive_allow)_polic(?:y|ies)|managed_policy_arns|acl|permissions_boundary|"
                  r"iam_instance_profile|allowed_account_ids|statement"),
    (NETWORK, r"(?:\w+_)?(?:security_groups?|security_group_ids|subnets?|subnet_ids?|subnet_mapping|ingress|egress|cidr_blocks?|"
              r"publicly_accessible|associate_public_ip_address|internal|vpc_config|vpc_options|network_configuration|vpc_id)"),
))


def _about(settings: Iterable[str]) -> set[str]:
    return {topic for name in settings for topic, names in _SETTINGS if names.fullmatch(name)}


def _aws(kind: str, settings: Iterable[str]) -> str:
    short = re.sub(r"\Aaws(?:cc)?_(?:ec2_)?", "", kind)
    found = {next((topic for topic, types in _TYPES if types.fullmatch(short)), AWS)}
    # Of a resource that is a policy itself, the type says what the policy is about.
    found |= _about(name for name in settings if not (name == "policy" and kind.endswith("_policy")))
    return min(found, key=ORDER.index)


def topic_of(block: Block, settings: Iterable[str], provider: str) -> str:
    """The topic of an edited block. `provider` is the service when it is not AWS."""
    if provider:
        return OUTSIDE
    if block.kind in ("resource", "data"):
        return (_aws(block.type, settings) if block.type.startswith(("aws_", "awscc_"))
                else RUNS if block.type in ("null_resource", "terraform_data", "external") else SETUP)
    if block.kind == "module":
        source = block.body.get("source") if isinstance(block.body, dict) else None
        # What is passed to a module can say more than that the module is not read.
        return min([SETUP if local_folder(source, ".") is not None else MODULE, *_about(settings)], key=ORDER.index)
    return FILES if block.type == "module_files" else SETUP
