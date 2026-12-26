# AWS public access

These are the worst default decisions for the changes shown, without a repository policy.
Full path means the service can link the internet to sensitive data.
A direct check flags a setting without tracing a path.

| Service | Status | What is read | What is not read | Worst result a public change gives |
| --- | --- | --- | --- | --- |
| Security groups | Full path | Inbound networks and ports, including sensitive ports on unattached groups | Outbound rules | BLOCK |
| EC2 | Full path | Attached groups, instance profiles and enabling a public IP | Public IP on a new instance | BLOCK |
| IAM | Full path | Role trust and S3 read permissions | Unresolved policy expressions | BLOCK |
| S3 | Full path | Bucket policies, canned ACLs and sensitive tags | Explicit ACL grants | BLOCK |
| KMS | Direct check | Public key use, including decryption | Unresolved policies | BLOCK |
| SNS | Direct check | Public topic access, including publishing | Unresolved policies | REVIEW |
| SQS | Direct check | Public queue access, including sending | Unresolved policies | REVIEW |
| Secrets Manager | Direct check | Public access to secret values | Unresolved policies | BLOCK |
| ECR | Direct check | Repository policies allowing image pulls | Unresolved policies | REVIEW |
| RDS | Direct check | Public instance address plus open database port | Cluster-level public flag | BLOCK |
| Lambda | Direct check | Function URLs without authentication | Invocation permissions | REVIEW |
| API Gateway | Direct check | Methods and routes without authentication | OPTIONS methods | REVIEW |
| ECS | Direct check | Public task IPs of a service | Task definitions | REVIEW |
| Load balancers (ALB/NLB) | Direct check | Internet-facing scheme | Listeners | REVIEW |
| CloudFront | REVIEW for unread changes | No public access check | Viewer access restrictions | REVIEW |
| DynamoDB | REVIEW for unread changes | No public access check | Table resource policies | REVIEW |
| VPC and networking | Direct check | Enabling public IPs on a subnet, default routes to an internet gateway and Elastic IP attachments | Network ACLs | REVIEW |

**What gets REVIEW**

- Opening a database, cache, search or container management port to everyone, even on an unattached group.
- Enabling public IPs on an existing server, subnet, ECS service or launch template, turning an internal load balancer into a public one, or adding a default internet gateway route to an existing table.
  Inline and standalone routes count together. Two complementary /1 routes count as a default.
- Attaching an existing Elastic IP, attaching a new one to an existing server, changing an association target or adding an association or attached Elastic IP whose server cannot be matched.
- Associating an existing subnet with a table that has a default route to an internet gateway, or selecting such a table as the main table of an existing VPC. A missing table or unreadable routes also need REVIEW when the association changes.
- Adding a default internet gateway route to a table that is not in the input, because such a table exists already. Taking over the default table of an existing VPC counts too.
- Changing a dynamic route on an existing table or an unchecked default table setting such as gateway propagation.
- Changing an input used by an unreadable network setting, or losing visibility into a previously disabled setting.
- Changing a setting the checker cannot assess, including the unread examples above and network ACL rules.

**What can still be SAFE**

- Creating a public subnet or server, including a new Elastic IP attached to that new server.
- Associating a new subnet with a public table, or moving an existing subnet to a table without an internet gateway default.
- Adding a default internet gateway route to a new table, or moving the same route between inline and standalone forms on the same table.
- Replacing an enabled public IP setting with an unknown value, or leaving an unreadable setting and its inputs unchanged.
- Opening HTTP or HTTPS (80 or 443) without a visible server.
- Opening SSH to one public address without a network policy.

Longer active RDS backup retention, CloudFront cache times, stricter CloudFront viewer rules and DynamoDB billing
mode can also pass under the [limits for individual settings](coverage.md#changes-that-cannot-affect-what-is-reachable).
These checks do not establish who can view CloudFront content or use a DynamoDB table.

SAFE does not establish that a resource is private.

**Data loss checks (deletion and replacement -> REVIEW)**

- EC2 standalone server replacement (`aws_instance`, MEDIUM — root disk deleted by default, measured against AWS provider 5.100.0 and 6.75.0).
- S3 buckets (`aws_s3_bucket`, sensitive: HIGH; unmarked: MEDIUM).
- Databases and caches (HIGH): RDS/Aurora (`aws_db_instance`, `aws_rds_cluster`, `aws_rds_cluster_instance`), Redshift (`aws_redshift_cluster`), DocumentDB (`aws_docdb_cluster`), Neptune (`aws_neptune_cluster`), DynamoDB (`aws_dynamodb_table`), ElastiCache (`aws_elasticache_cluster`, `aws_elasticache_replication_group`), MemoryDB (`aws_memorydb_cluster`), OpenSearch/Elasticsearch (`aws_opensearch_domain`, `aws_elasticsearch_domain`), Timestream (`aws_timestreamwrite_table`).
- Storage and archives (HIGH): EBS (`aws_ebs_volume`, `aws_ebs_snapshot`), EFS (`aws_efs_file_system`), FSx (`aws_fsx_lustre_file_system`, `aws_fsx_windows_file_system`, `aws_fsx_ontap_file_system`, `aws_fsx_openzfs_file_system`), AWS Backup (`aws_backup_vault`), Glacier (`aws_glacier_vault`).
- Messaging, keys, and identity (HIGH): Kinesis (`aws_kinesis_stream`), SQS (`aws_sqs_queue`), MSK (`aws_msk_cluster`), MQ (`aws_mq_broker`), KMS (`aws_kms_key`, `aws_kms_replica_key`, `aws_kms_replica_external_key`), Secrets Manager (`aws_secretsmanager_secret`), SSM (`aws_ssm_parameter`), ECR (`aws_ecr_repository`), Cognito (`aws_cognito_user_pool`), CloudWatch Logs (`aws_cloudwatch_log_group`).

A Terraform plan can supply variable values and separate repeated instances.
For example, a plan can identify which Lambda URL lost authentication.
No service here needs a plan for its listed check.
See [detailed coverage](coverage.md) for limits and policy options.
