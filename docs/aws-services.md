# AWS public access

These are the worst default decisions for the changes shown, without a repository policy.
Full path means the service can link the internet to sensitive data.
A direct check flags a setting without tracing a path.

| Service | Status | What is read | What is not read | Worst result a public change gives |
| --- | --- | --- | --- | --- |
| Security groups | Full path | Inbound ports and networks | Outbound rules | BLOCK |
| EC2 | Full path | Attached groups and instance profiles | Public IP assignment | BLOCK |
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
| ECS | Not read | No public access check | Public task IPs | REVIEW |
| Load balancers (ALB/NLB) | Not read | No public access check | Internet-facing scheme | REVIEW |
| CloudFront | Not read | No public access check | Viewer access restrictions | REVIEW |
| DynamoDB | Not read | No public access check | Table resource policies | REVIEW |
| VPC and networking | Not read | No routing check | Network ACLs, routes and public IPs | REVIEW |

An unread change can still get **REVIEW** because the engine cannot assess it.
That includes the five unread examples above, using network ACLs for VPC.
Internet gateway routes, subnet public IP defaults and Elastic IP assignments can get **SAFE TO MERGE** (none).
EC2 public IP changes can also get SAFE.
Opening HTTP or HTTPS can get SAFE when the input shows no attached server.
Opening SSH to one public IP is recorded but can get SAFE without a network policy.
SAFE does not establish that a resource is private.

A Terraform plan can supply variable values and separate repeated instances.
For example, a plan can identify which Lambda URL lost authentication.
No service here needs a plan for its listed check.
See [detailed coverage](coverage.md) for limits and policy options.
