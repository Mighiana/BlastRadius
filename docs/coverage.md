# What the checker covers, in detail

**Find your question.** A shorter overview is in [AWS public access](aws-services.md).

- **Start here:** [supported resources](#supported-resources), [explicit exclusions](#explicit-exclusions)
- **Public access:** [public ranges](#public-ranges), [direct exposure checks](#direct-exposure-checks), [S3 bucket policies](#s3-bucket-policies), [KMS key and SNS topic policies](#kms-key-and-sns-topic-policies), [SQS, Secrets Manager and ECR policies](#sqs-secrets-manager-and-ecr-policies), [IAM role trust](#iam-role-trust), [more access for an AWS service](#more-access-for-an-aws-service), [more access to sensitive data](#more-access-to-sensitive-data), [permissions the graph does not follow](#permissions-the-graph-does-not-follow), [access that only becomes narrower](#access-that-only-becomes-narrower)
- **Data that is deleted or less protected:** [data loss checks](#data-loss-checks), [data protection on resources that stay](#data-protection-on-resources-that-stay), [protection settings that get weaker](#protection-settings-that-get-weaker), [removed sensitive tags](#removed-sensitive-tags), [commands and removed protections](#commands-and-removed-protections), [empty input and removed resources](#empty-input-and-removed-resources)
- **How your files are read:** [files beside the `.tf` files](#files-beside-the-tf-files), [IAM policy source forms](#iam-policy-source-forms), [local modules in source files](#local-modules-in-source-files), [locals](#locals), [variable defaults](#variable-defaults), [tags that mark a bucket as sensitive](#tags-that-mark-a-bucket-as-sensitive), [tags of the provider](#tags-of-the-provider), [numbers as text, defaults and modules without a version](#numbers-as-text-defaults-and-modules-without-a-version)
- **Saved plans:** [modules, `count` and `for_each` in plans](#modules-count-and-for_each-in-plans), [defaults in plans of applied infrastructure](#defaults-in-plans-of-applied-infrastructure), [new resources in plans](#new-resources-in-plans), [digests in a reduced plan](#digests-in-a-reduced-plan)
- **What a review asks you to look at:** [the places to look at](#the-places-to-look-at)
- **Why something needs no review:** [edits that mean nothing to Terraform](#edits-that-mean-nothing-to-terraform), [changes that cannot affect what is reachable](#changes-that-cannot-affect-what-is-reachable), [unchanged parts outside coverage (inherited)](#unchanged-parts-outside-coverage-inherited), [inert (non-blocking) types](#inert-non-blocking-types), [new versions of a program or of the AWS provider](#new-versions-of-a-program-or-of-the-aws-provider), [who reads a changed tag key](#who-reads-a-changed-tag-key)
- **For developers:** [input adapters](#input-adapters), [fixed analysis budgets](#fixed-analysis-budgets), [additive Python contracts](#additive-python-contracts), [JSON and SARIF contracts](#json-and-sarif-contracts), [public network ranges](#public-network-ranges), [verification and integration boundary](#verification-and-integration-boundary)

## Input adapters

`parse_file` and `parse_directory` read local UTF-8 `.tf` files without evaluating
Terraform. Directory parsing is nonrecursive, matching a single Terraform root.
Terraform `.tf.json` inputs are not evaluated; their presence in a source root
is diagnosed. HCL quotations, heredocs and literal resource references retain
the original parser normalization contract. Literal variable defaults are used
as described under Variable defaults. Literal `jsonencode` policy
documents are normalized (see below). A local is replaced by its value. Other variables, unsupported
functions, `dynamic`, resource `count` and `for_each`, and unexpanded module calls are
diagnosed when relevant rather than silently establishing safety.

### Files beside the `.tf` files

The files of a folder are chosen as Terraform chooses them (`IsIgnoredFile` in its `configs`
package): a hidden file (`.x.tf`), an editor backup (`x.tf~`, `#x.tf#`), an upper case ending
(`X.TF`) and a folder named `x.tf` are not read, in folders, local modules, Git, the GitHub App,
the Action and MCP. A hidden `.x.auto.tfvars` is read, as Terraform reads it. A file with a byte
order mark is read. The `.terraform/` folder of `terraform init` is never a Terraform folder of its own.

| File | Answer |
|---|---|
| `*.tf.json`, `*_override.tf.json` | REVIEW, the message names the file |
| `*.tofu`, `*.tofu.json` (OpenTofu) | REVIEW when one is added, removed or changed, or when a `.tf` file changes that a `.tofu` file of the same name replaces, or when the file is a link or too large to compare; otherwise a note that names it |
| `terragrunt.hcl` | REVIEW when it changes in the Terraform folder, or when it is a link or too large to compare; otherwise a note |
| `.terraform.lock.hcl` | a note that names the provider and both versions; REVIEW for a new provider, another source for the same name, the same version with none of its earlier checksums, or a file that could not be read or compared (a link to another file, too large, or not as Terraform writes it) |
| `terraform.tfvars(.json)`, `*.auto.tfvars(.json)` | use literal root assignments and name the files in the variable note |
| `-var-file`, `TF_VAR_` in a changed workflow or Makefile | the review names the changed file |
| `*.tfbackend`, `*.tftest.hcl`, `*.tfmock.hcl` | not read; they do not change what `plan` creates |

Only the Terraform folder itself is looked at for Terragrunt and lock files, and for OpenTofu files also
the folders of its local modules (there without a note while nothing changes). An OpenTofu file can call
more modules, so below a folder that has one every OpenTofu file counts. An upload
has only the `.tf` files that were given, and its answer says so.

### IAM policy source forms

| Construct | Status |
|---|---|
| heredoc JSON | supported |
| literal JSON string | supported |
| `jsonencode` literal object | supported |
| `jsonencode` with `aws_*` resource references (bare or `"${ref}"`) | supported |
| `jsonencode` containing `var.`/`local.`/`data.`/`module.`/`each.`/`count.` references | review required — `IAM_POLICY_EXPRESSION_UNRESOLVED` |
| `jsonencode` containing other function calls | review required — `IAM_POLICY_EXPRESSION_UNRESOLVED` |
| `jsonencode` strings with non-`aws_*` `${...}` interpolation (in any field or key) or `%{...}` directives | review required — `IAM_POLICY_EXPRESSION_UNRESOLVED` |
| Policy strings that only *look like* references (`"aws_s3_bucket.x.arn"`, `"\u0061ws_…"`, `"$${aws_…}"`, text containing an address) | literal text — never linked to a resource; only real traversals and `${aws_*}` templates create edges |
| `jsonencode` expressions longer than 128 KiB (AWS inline policies are ≤10 KiB) | review required — `IAM_POLICY_EXPRESSION_UNRESOLVED` |
| `jsonencode` strings with `\n \t \r \" \\ \uNNNN \UNNNNNNNN` escapes, `$${` / `%%{` | supported (decoded as Terraform does; invalid escapes are malformed) |
| malformed or structureless policy | review required — `INVALID_POLICY` |

`jsonencode` arguments are read by a bounded allowlisted expression reader
(`blastradius/parser/expression.py`): objects, lists, strings, numbers,
booleans, null, Terraform resource traversals and interpolated references —
nothing else. `aws_*` traversals are normalized to the same `"${address.arn}"`
form the plan parser emits, so heredoc JSON, literal JSON and `jsonencode` all
converge on one canonical policy representation before coverage validation and
graph construction. Unresolvable sub-expressions emit
`IAM_POLICY_EXPRESSION_UNRESOLVED` with a short bounded reason (never raw
policy text) and the analysis stays REVIEW rather than guessing permissions.
The reader has no `eval`/`exec`, runs no Terraform, and enforces node, depth
and size budgets independent of the file-level limits.

`parse_plan`, `parse_plan_file`, and `parse_plan_pair` read saved Terraform plan
JSON. Prefer full `planned_values` and `prior_state.values` snapshots. The
`resource_changes` fallback remains available but is diagnosed as potentially
partial when a phase snapshot is absent. Unknown security-relevant values in
`after_unknown` and `proposed_unknown` are diagnosed. Unknown identity/computed
fields that do not affect modeled security are not blanket failures.

Plan configuration references recover candidate relationships only. Prior-state
links use prior-state identities and cannot be overwritten by candidate
configuration. Duplicate resource addresses are diagnosed and
excluded from graph construction. Ambiguous plan identity matches are not
selected arbitrarily; unresolved relationship members remain diagnostic.

### Modules, `count` and `for_each` in plans

A plan lists every instance, so resources inside modules and with `count` or
`for_each` join the graph under their full address, for example
`module.app["blue"].aws_instance.web[0]`. Links use the resolved value first. When
the value is still unknown, the reference is followed through module inputs and
outputs. It counts only when it names one instance, by index or because just one exists.

A plan shows that `each.key` or `count.index` takes part in a value, but not how.
In a first plan, a link such as `aws_security_group.web[each.key].id` is therefore
not drawn, and the result needs review. After the first apply the IDs are known and
the link is exact. Locals are not followed either, because a plan does not contain them.

A resource that the plan moves to a new address (`previous_address`) is compared
with itself, so moving code into a module does not look like a new path.

In source files, resource `count` and `for_each` are not expanded. Local modules are read, as described next.

### Local modules in source files

A call with a local source (`source = "./modules/web"` or `"../modules/web"`) is read
together with the root folder. Its resources appear under their Terraform address, for
example `module.web.aws_instance.app`. Inputs, defaults and outputs are put in place, also
through several levels of modules.

A local call can have up to 50 instances. Use a literal nonnegative whole number for
`count`, or a map with literal keys and values or `toset(["checkout", "returns"])` for
`for_each`. The collection or number can also come from one local written that way.
Inputs can use `each.key`, `each.value`, a field such as `each.value.name`, or
`count.index` directly or in a plain quoted string. Read outputs by literal index,
such as `module.logs["checkout"].name` or `module.logs[0].name`. Changing a key
removes the old resources and adds new ones unless a literal `moved` block links them.

A call is **not** read, and the result needs review (`UNEXPANDED_MODULE`), when:

* the source is a registry, Git or other remote address
* the instance set depends on a variable (even with a default), another expression or a computed key
* the call exceeds 50 instances or a repeated module contains another module call
* the module calls itself, or modules depend on one another in a circle
* its folder is missing, is a symlink, or holds a `.tf.json` or override file
* an input is missing, or the module has no variable with that name
* the code uses the module as a whole (`module.web`) or an output that does not exist
* the project has more than 200 module calls, or becomes too large

The diagnostic names the reason. The other modules are still read. When only the change makes a module unreadable,
the review says that its content can no longer be compared; it does not call the parts removed. When the files of a module that is not read
change, the review names each of those files. Directory input reads modules inside the given folder only.
Git input and the GitHub App also read modules elsewhere in the same repository.
A generated fix is offered for files in the root folder only.

### Defaults in plans of applied infrastructure

After an apply, a plan also contains settings that the code never wrote. These are
ignored, because they add nothing:

| Value | Ignored when |
| --- | --- |
| Bucket `acl` | it is null and the plan shows the bucket's grants |
| Bucket `grant` | it is a single full-control grant to an account, the change leaves it as it is, and all buckets in the plan name the same account. `OWNER_GRANT_ASSUMED` records this without blocking |
| Bucket `policy` | it is empty, or repeats an `aws_s3_bucket_policy` that is read separately |
| Role `inline_policy` | a separate role policy for that role has the same name and content |
| Role `managed_policy_arns` | a separate attachment for that role has the same ARN |
| Role `permissions_boundary` | it is empty |
| Security group `ingress` range | it belongs to a separate rule that this plan changes or deletes, and the group itself does not change |

Everything else still needs review, for example a public grant, a policy added by hand
or a value that is unknown until apply, apart from the cases below. The plan does not
name the owner of a bucket, so check the noted grant if another account may have been
given access.

### New resources in plans

Before a resource exists, its plan marks many settings as unknown. Three kinds need no review:

* **A link to another resource of the plan**, when the plan names exactly one target and the
  Terraform files show its plain address, such as `aws_iam_policy.app.arn`.
* **A setting that the code does not set.** A plan lists every argument that is set, so this
  is certain. AWS then uses a private default: a bucket without policy, ACL or grants, a
  key, topic, queue or secret with access for its own account only, a role without managed
  policies, a security group without incoming rules.
* **A missing prior state**, when the plan only creates resources.

A bucket's `grant` is included although it is a block: ACLs are off for every new bucket, so
AWS refuses a grant while it creates one. `inline_policy` is not included.

A plan does not show everything: not a `dynamic` block whose number of copies is unknown, not what
an expression makes of the address it refers to, and not an ID that is written out beside a new
security group. The files show it, so the check of files and plan together (`--repo` with `--plan`)
settles the links and the roles of the root module. A new role or link inside a module, or a
check of the plan alone, still needs review. So does a server without a security group, because it
gets the default group of its network.

## Supported resources

| Resource | Modeled input |
|---|---|
| `aws_security_group` | Inline ingress with known protocol, ports and public CIDRs |
| `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` | Merged into their root security group when the group, ports and ranges are known |
| `aws_instance` | Security group attachments, instance profile |
| `aws_iam_instance_profile` | Role reference |
| `aws_iam_role` | Role node |
| `aws_iam_role_policy` | Role link and JSON policy |
| `aws_iam_policy` | JSON policy for modeled attachments |
| `aws_iam_role_policy_attachment` | Role + modeled policy link |
| `aws_s3_bucket` | Bucket identity, canned ACL, sensitivity tags (the name alone does not mark a bucket) |
| `aws_s3_bucket_acl` | Bucket link + canned ACL |
| `aws_s3_bucket_policy` | Bucket link + anonymous object-read JSON policy |
| `aws_s3_bucket_public_access_block` | Bucket link + four known boolean flags |

Inline legacy bucket `policy` attributes and explicit ACL grant blocks are
diagnosed rather than silently treated as modeled policy documents. The
security model documents the deliberate broad IAM privilege compatibility.

### Public ranges

Ingress ranges are merged before they are judged, within a rule and across rules of
one group with the same protocol and ports. Ingress counts as public when the
merged ranges open at least 2^24 public IPv4 addresses (a /8) or 2^112 public IPv6
addresses (a /16), so `["0.0.0.0/1", "128.0.0.0/1"]` is treated as `0.0.0.0/0`.
Private, shared, loopback, link-local, multicast and reserved space is not counted.
Smaller public ranges are not counted as public. A new one still asks for review from 512 public
IPv4 addresses (a /23) or a /47 of IPv6 by default; see [public network ranges](#public-network-ranges). Ranges split across rules with different
ports are judged separately. For a [public database](#direct-exposure-checks), every rule that reaches its port counts together.

### Direct exposure checks

These settings are named when a change introduces them, even without a complete
attack path. They are single-resource checks (`blastradius/security/exposures.py` and `blastradius/security/network.py`),
not graph nodes, so most of these resource types stay listed as outside path coverage.

| Finding | Detected from | Result by default |
|---|---|---|
| Database open to the internet | `publicly_accessible = true` plus an attached security group open to the internet on the database port | BLOCK |
| Database with a public address | `publicly_accessible = true` on `aws_db_instance`, `aws_rds_cluster_instance`, `aws_redshift_cluster` | REVIEW |
| Lambda URL without sign-in | `aws_lambda_function_url` with `authorization_type = "NONE"` | REVIEW |
| API route without sign-in | `aws_apigatewayv2_route` with `authorization_type`, or `aws_api_gateway_method` with `authorization`, that is `"NONE"` or not set. `OPTIONS` and the routes of a WebSocket API other than `$connect` are left out | REVIEW |
| Public secret policy | Read or change a secret or its policy | BLOCK |
| Public queue policy | Send, receive, delete or purge messages, or change the queue or its policy | REVIEW |
| Public repository policy | Pull, push or delete images, delete a repository or change its policy | REVIEW |
| Full administrator permissions | `Action *` on `Resource *` in IAM policies or `aws_iam_policy_document`, or an attached `AdministratorAccess` | REVIEW |
| SSH/RDP open to the internet | inline ingress, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` | REVIEW; BLOCK with `block_public_admin_ports` |
| Sensitive port open to the internet | The same three ingress forms allow everyone on TCP or UDP to one of the ports of AWS Security Hub control EC2.19 (20, 21, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 4333, 5000, 5432, 5500, 5601, 8080, 8088, 8888, 9200, 9300) or to 139, 1521, 2049, 2375, 2376, 5439, 5900, 5985, 5986, 6379, 11211 or 27017, including ranges and unattached groups | REVIEW |
| Existing resource gains internet access | Enable public IPs, make a load balancer public, point a default route at an internet gateway, or attach an Elastic IP | REVIEW |

SSH, RDP and all-port rules keep their administrative finding. A database already
reported open to the internet covers its own port.

The check flags these changes on existing resources only.

- Turn on `associate_public_ip_address` on an `aws_instance` or `aws_launch_configuration`.
- Turn on `map_public_ip_on_launch` on an `aws_subnet`.
- Turn on `network_configuration.assign_public_ip` on an `aws_ecs_service`.
- Turn on `network_interfaces.associate_public_ip_address` on an `aws_launch_template`.
- Set `internal` to `false` on an `aws_lb` or `aws_alb`. Removing it also makes the load balancer public.

The check does not trace traffic through services or load balancers.

The network check combines standalone `aws_route` resources with inline routes on
each `aws_route_table` or `aws_default_route_table`. Adding an internet gateway
default to an existing table needs REVIEW. Each family counts separately.
`0.0.0.0/1` plus `128.0.0.0/1` counts like `0.0.0.0/0`, and `::/1` plus
`8000::/1` counts like `::/0`. Moving the same route between forms or creating
a table with its routes can be SAFE. A changed `dynamic "route"` block on an
existing table needs REVIEW. Plans show the resulting routes or unknown values.
Changes to unchecked default table settings such as `propagating_vgws` need
REVIEW. Metadata such as a Name tag can change without a finding.

Adding or changing an `aws_route_table_association` needs REVIEW when an existing
subnet starts using a table with either internet gateway default above. The same
rule applies to `aws_main_route_table_association` for an existing VPC. Plans use
resolved IDs when available. A subnet or VPC outside the input counts as existing.
If the table is missing or its routes are unreadable, the changed association
needs REVIEW. A new subnet or VPC can start with a public table. Selecting a
table without an internet gateway default or renaming an unchanged association
with a `moved` block adds no finding, and neither does another association that gives
the same subnet the same table, or one with no wider default route. Removing the association of a subnet or VPC that
stays needs REVIEW, because the main route table then applies, unless its table already had such a route. In Terraform
files a `count` or `for_each` of the association that changes while that of the subnet stays the same needs REVIEW too,
because links may have gone, unless both are plain numbers and the new one is larger. Plans still use `UNREAD_SETTING_CHANGED`
for changes of a main association that are visible only as a settings digest.

Attaching an existing `aws_eip` via `instance` or `network_interface` needs REVIEW.
A new `aws_eip` or `aws_eip_association` attached to an existing instance also
needs REVIEW. Attaching it to a new instance can be SAFE. Changing an association's
`instance_id` or `network_interface_id` needs REVIEW, as does a new association or
attached Elastic IP that cannot be matched to an instance in the input, including an
interface target. A route table that is not in the input counts as existing,
and so does a default route table, unless its VPC is new in the same change.
In a plan, an ID that is not known yet counts as new only when the configuration leads to a server,
table or VPC that the plan creates. Moving an attached Elastic IP to another server needs REVIEW too.

A disabled network setting that becomes unreadable needs REVIEW. An enabled
setting becoming unreadable adds no exposure. When the value was unreadable before,
the file check asks for REVIEW if the setting itself changes to anything but off, or if
what gives it its value changes: a default, a variable file, a local, `for_each` or `count`. These checks alone do not prove reachability.

A database counts as covered, so an ordinary change to it can be SAFE, only when its
public access is known: `publicly_accessible` is `false` (or absent in HCL, where
RDS defaults to `false`), or it is `true` and its port and all attached security groups are
known. Variables, `null`, a value missing from a plan, unknown security groups on
a public database, a private database whose security group is open to everyone, and
Redshift clusters that do not write the setting still need review. This covers direct
public access only: paths to a private database through a server are not modeled.

`block_new_sensitive_exposure: false` changes the database block to a review.
Standalone rules linked to a root security group also join its graph edges, so
they can complete an attack path. With plan JSON these checks also cover
resources inside modules and `count`/`for_each`. Values from variables or module
inputs are resolved in plan JSON. In source files only locals, literal defaults and the inputs of [local modules](#local-modules-in-source-files) are.

### Locals

`local.name`, also with a key or an index (`local.ports.ssh`, `local.ranges[0]`), is replaced by
what the `locals` block says, through other locals too. Nothing outside the files can change a
local, so this is not an assumption. What the local contains is then read like any other value:
a function in it still needs review, and a variable in it counts as described next. A local that is
defined twice, or in a circle, is not replaced.

`merge()` of maps that are written out, or that come from locals, is read as one map in the
tags of an S3 bucket. The policy of an IAM role, an IAM policy or a bucket may also be a
`data.aws_iam_policy_document` in the same folder. It is read like the same policy in JSON. A
document that uses `source_policy_documents`, `dynamic` or a value that is not known needs review.

Of the tags of a bucket only those have to be known that can mark its data as sensitive.
`merge(var.tags, { sensitive = "true" })` marks the bucket whatever `var.tags` holds. In
`merge({ sensitive = "true" }, var.tags)` the variable could say something else, so that needs a look.

### Variable defaults

Directory and Git inputs start with the declared default, if any. In the root folder,
Terraform loads `terraform.tfvars`, then `terraform.tfvars.json`, then all
`*.auto.tfvars` and `*.auto.tfvars.json` together in filename order. The last assignment
to each variable wins, even without a default. Local modules receive these values
through their inputs. The GitHub App sees changed filenames only and uploads contain
only `.tf` files.

Literal strings, numbers, booleans, lists and maps replace `var.name` alone or inside
a plain string or heredoc under the same rules as defaults. Functions, operators,
`count`, `for_each` and types containing `object(...)` stay unresolved. Terraform can
add optional object attributes or discard undeclared ones. Sensitive or secret-looking
file values stay unresolved, and so does a value such as `null` or a function; the default is not
used in its place. An automatically loaded file that is not valid, repeats a key, is too large or cannot be
opened requires review in a project that declares variables. Another file that is not valid, such as `env/prod.tfvars`, does so when it changes.

A dangerous default is judged like a written value, so it can BLOCK. The same applies
to an automatic assignment. Both are assumptions (`VARIABLE_DEFAULT_ASSUMED`) because
the analysis cannot see command-line flags (`-var`, `-var-file`) or `TF_VAR_` settings.
A default needs review unless the resource and the default are the same on both sides and the change adds no node or link,
or the whole change is neutral as described under
[Unchanged parts](#unchanged-parts-outside-coverage-inherited).

A change to what `.tfvars` or `.tfvars.json` files set for such a variable also needs review.
Only the effective automatic assignment counts. Narrowing a directly assigned ingress
CIDR list can be neutral when every use is harmless. Other variable files such as
`prod.tfvars` and `env/prod.tfvars` are compared for changes without substituting their
values. Directory and Git inputs skip `.git`, `.terraform`, `.terragrunt-cache` and
`node_modules`. Use plan JSON to check the actual values.

### Tags that mark a bucket as sensitive

| Tag | Values |
|---|---|
| `Sensitive`, `SensitiveData`, `ContainsSensitiveData`, `PII`, `ContainsPII`, `HasPII`, `PHI`, `ContainsPHI`, `HasPHI`, `blastradius_sensitive` | `true`, `yes`, `1` |
| `Classification`, `InformationClassification`, `InfoClassification`, `SecurityClassification`, and every key with `DataClass` in it, such as `DataClassification` | a value with the word `pii`, `phi`, `pci`, `hipaa`, `secret`, `confidential`, `restricted` or `sensitive` |
| `Sensitivity`, `DataSensitivity`, `Confidentiality`, `DataConfidentiality` | the same words, and `high` or `critical` |

Capital letters, spaces, `_` and `-` in a key make no difference, and neither does a prefix that ends with `:` or `/`:
`acme:data-classification` is the same key as `DataClassification`. A word right after `non`, `not` or `no` does not
count, so `non-sensitive` and `No PII` mark nothing. No other key or value is recognized, for example `DataType = "personal"`.

### Tags of the provider

A bucket can also be marked as sensitive by the `default_tags` of its provider, with the
same keys and values as its own tags. An own tag with the same key wins. The provider that
the bucket names is used, also inside a local module. When the default tags cannot be read,
the bucket has a gap, unless its own tags already hold a marker. A value from elsewhere is
no gap when its key is written out and is not one of these keys. When a variable gives the
tags, its default is used, and it is named as an assumption only when the default or a variable
file holds a marker. In a plan the marker is read from `tags_all`; while Terraform does not
know that value yet, it is not seen.

### Removed sensitive tags

When a change removes a bucket's sensitive tag, or changes it to a value that is not
recognized, the result is at least REVIEW. If the same change also makes that bucket
reachable from the internet, it is still judged as sensitive and blocked. A bucket
that is renamed in the same change is treated as a new bucket.

### Empty input and removed resources

Each side is counted separately: managed resources of every type (including
unsupported ones) and module calls. Variables, locals, outputs, providers, data
sources and comments do not count.

| Before | After | Result |
|---|---|---|
| none | none | `NOTHING_TO_ANALYZE` blocking diagnostic, REVIEW, `complete = false` |
| none | some | Normal analysis; `EMPTY_BASELINE` non-blocking note |
| some | none | `all_resources_removed` finding (HIGH), REVIEW |

Removed attack paths are still listed when everything is removed, but the result
is never called an improvement, and the reports say that a score of 100 for an
empty configuration says nothing about safety. In Git mode a new Terraform folder is compared
with an empty one, and so is a folder that the change removes. It exits 2 when neither ref has a
`.tf` file there, and a `.tf.json` file still adds
`UNSUPPORTED_HCL_JSON`.

### Data loss checks

A change counts as a data-loss risk (REVIEW) when it removes or replaces a data-holding resource,
changes its effective AWS region (through a provider block, provider alias, local module `providers` map,
or AWS provider v6 per-resource `region`), removes `lifecycle.prevent_destroy = true`, weakens a
data-protection setting (final snapshots, backups, deletion protection, retention, versioning, logging,
encryption, or object lock), removes an IAM `Deny` policy or `permissions_boundary`, or adds an `import` block.

`protected_resource_removed` (HIGH, REVIEW) covers sensitive S3 buckets,
databases (`aws_db_instance`, `aws_rds_cluster`, `aws_rds_cluster_instance`, `aws_redshift_cluster`),
DynamoDB tables, Kinesis streams, SQS queues, ECR repositories, KMS keys and replicas,
Secrets Manager secrets, SSM parameters, EBS volumes and snapshots, EFS file systems,
FSx file systems (`aws_fsx_lustre_file_system`, `aws_fsx_windows_file_system`, `aws_fsx_ontap_file_system`, `aws_fsx_openzfs_file_system`),
Backup vaults, Cognito user pools, OpenSearch/Elasticsearch domains, ElastiCache clusters
and replication groups, MemoryDB clusters, DocumentDB and Neptune clusters, MSK clusters,
MQ brokers, Timestream tables, Glacier vaults, and CloudWatch log groups.
Unmarked S3 buckets and standalone `aws_instance` replacements (root disk deletion/replacement,
measured against AWS provider 5.100.0 and 6.75.0; version-dependent settings such as
`placement_group`, `placement_group_id`, `placement_partition_number` (in 6.x always "may replace":
the files need not say that a server is a Spot server; a saved plan does), `cpu_options.{core_count,threads_per_core}`, and `associate_public_ip_address`
when one side is omitted report "may replace" unless proven safe)
are also covered at MEDIUM (REVIEW).
It applies to whole blocks and individual copies, including those in local modules.
Removing `lifecycle.prevent_destroy = true` (or a resource/local module that had it),
changing an AWS provider's `region`, or removing a managed IAM `Deny` policy, its attachment,
or a role's `permissions_boundary` also requires REVIEW.

What is **not** covered:
- Replacements that a Terraform provider decides only at `plan` or `apply` time beyond the short list below (check a saved Terraform plan to see what Terraform will actually replace).
- Snapshots, backups, or replication configured outside this Terraform configuration.
- Retention policies or deletes inside the data itself (such as SQL statements, application deletes, or object expiry managed outside Terraform).

Replacing one of these resources also needs REVIEW. Terraform destroys the old
object. A volume created from a snapshot contains the data in that snapshot.
It lacks writes made after the snapshot. `create_before_destroy` alone does
not copy data.
Plans show replacement in either action order. A move alone does not count.
Reduced plans keep only the top-level setting names from `replace_paths`.

For files, we compare a short list of settings that force replacement.
Examples include the RDS engine, username, `identifier_prefix` and adding `replicate_source_db`,
the EBS availability zone, `multi_attach_enabled` and `outpost_arn`, and
the name of a DynamoDB table. We also check RDS
restores (from a snapshot or a point in time) and changes between a name and a generated prefix
for sensitive buckets, log groups, secrets, RDS DB instances and RDS cluster instances.
An RDS DB instance can change its `identifier` in place, and removing `replicate_source_db` promotes a replica in place.
Changing the provider alias or its AWS `region`, adding or editing a `replace_triggered_by` list,
or changing a resource it reaches (directly or through other resources) needs review. We compare the referenced
block as a whole even when the trigger selects one attribute.
Adding or changing an `import` block (or `importing` in a plan) also needs review because Terraform can modify or replace the existing AWS resource.
In a plan, an imported resource only gets a note (`IMPORTED_UNCHANGED`) when the plan proves that Terraform does not change it:
the action is `no-op`, `importing.id` is a text, `before` equals `after`, nothing is unknown, there is no `previous_address`,
the plan is `complete`, `applyable` is not false and nothing is deferred. Its present settings are not judged as new.
A plan with `deferred_changes` is never SAFE: it does not show the deferred changes.
A security group whose `description`, `name`, `name_prefix` or `vpc_id` changes is replaced (measured with AWS provider
5.100.0 and 6.75.0). It holds no data, so it only gets a note (`GROUP_REPLACED`): deleting the old group fails or waits
while servers still use it. In a plan, every replaced security group gets this note.
We report changed literals together. Rewriting a direct variable reference
as its literal default (or the reverse) is unchanged if no variable file overrides it. A changed expression or input needs
review when we cannot tell whether the value changed. So does a setting that
was missing before, unless the default of the provider is known. Check the plan for other settings and provider-specific rules.

ForceNew lists for `aws_instance`, MSK, MQ, FSx (4 types), MemoryDB, Timestream, and Glacier
can be re-verified against any `hashicorp/terraform-provider-aws` tag with
`python scripts/check_forcenew.py --tag <tag>`. Results against `v5.100.0` and `v6.75.0`:

| Resource | `v5.100.0` static `ForceNew` | `v6.75.0` static `ForceNew` | Notes |
| --- | --- | --- | --- |
| `aws_instance` | 47 | 47 | Only the 7 `ebs_block_device.*` no-op attributes (`delete_on_termination`, `encrypted`, `iops`, `kms_key_id`, `throughput`, `volume_size`, `volume_type`) are intentionally excluded; conditional/6.x/CustomizeDiff attributes (`user_data*`, `region`, `placement_*`, `cpu_options.*`, `primary_network_interface`, `secondary_network_interface`) are handled separately. |
| `aws_msk_cluster` | 8 | 8 | Tracks `cluster_name`, `encryption_info`, and the 3 ForceNew leaf fields of `broker_node_group_info` (`client_subnets`, `security_groups`, `az_distribution`). |
| `aws_mq_broker` | 10 | 10 | Exact match (`storage_type` is an in-place update). |
| `aws_fsx_lustre_file_system` | 13 | 12 | All static ForceNew matched; `file_system_type_version` (static in 5.100.0, CustomizeDiff in 6.75.0), lower `storage_capacity`, and `metadata_configuration.iops` report "may be replaced". |
| `aws_fsx_windows_file_system` | 9 | 10 | Exact match (`network_type` added in 6.x). |
| `aws_fsx_ontap_file_system` | 7 | 8 | All static ForceNew matched (`network_type` in 6.x); `ha_pairs` and `throughput_capacity_per_ha_pair` report "may be replaced". |
| `aws_fsx_openzfs_file_system` | 9 | 10 | Exact match including `root_volume_configuration.copy_tags_to_snapshots` (`network_type` in 6.x). |
| `aws_memorydb_cluster` | 11 | 12 | Exact match (`network_type` added in 6.x). |
| `aws_timestreamwrite_table` | 6 | 6 | Tracks `database_name`, `table_name`, and `schema.composite_partition_key.{name,type}`. |
| `aws_glacier_vault` | 1 | 1 | Exact match (`name`). |

For files, we compare whole-number `count` values and the keys of literal maps
or string sets made with `toset`. We follow locals, simple boolean conditions
and defaults of variables declared once with no `.tfvars` override. If we cannot
compare the copies, a change to the expression or its inputs needs review.
We also compare `length(var.l)` and `length(local.l)` for literal lists.
For `for_each`, a `set(string)` variable can have a literal list default.
Growth alone is safe. If copies depend on another resource, we check for
changes to its `count` or `for_each`. For `count = length(aws_subnet.s)`
and similar references, increasing a literal count or adding names to a
literal string set preserves the existing copies. Any edit to a data source used for
the copies needs review.
Adding or removing `count` preserves index zero. Switching to or from
`for_each` replaces copies unless a literal `moved` block maps them.

A whole block can move to a new address of the same type. The old address must
disappear and only one move may target the new address. We still check the
copies and report a sensitive bucket that loses its tag during a rename.
Nothing is reported as removed when the change contains a `.tf.json` file,
because its resources are not read; that input already needs review. In plan
mode only resource instances count (a destroy plan keeps its module
declarations, so a declaration is not a resource), and buckets in modules are
checked for the sensitive tag. A `removed` block with `destroy = true` gives no exemption. In a plan, a `removed`
block with `destroy = false` (action `forget`) keeps the resource as it is in AWS, so its exposures still count, and
gives a note that names it (`NO_LONGER_MANAGED`). The note needs no review only for types that hold nothing and protect
nothing (security groups and their rules, IAM roles, subnets, route tables, routes and their associations); every other
type, and an old (`deposed`) object, needs review. `moved` blocks are read from HCL; in plan mode a renamed
resource is recognized by the `previous_address` that Terraform writes.

CLI JSON and the server result add `nothing_to_analyze` (boolean) and
`new_findings` (`kind`, `severity`, `resource`, `title`).

### IAM role trust

`assume_role_policy` of every `aws_iam_role` (root, module and indexed) is read
by one shared evaluator, `blastradius.security.resource_policy.evaluate_audience`.
It gives one audience per Allow statement:

| Audience | Meaning | Result |
| --- | --- | --- |
| public | `"*"`, `{AWS = "*"}`, or a GitHub Actions provider with no `:sub` condition that names an owner | `public_role_trust`, critical, BLOCK, and an `INTERNET → role` link (`PUBLIC_TRUST`) for root roles |
| external | an account ID, or a root, role or user ARN in an account not known to be yours | `external_role_trust`, high, REVIEW |
| restricted | open principal narrowed by a recognized condition; GitHub `:sub` naming an owner | `restricted_role_trust`, medium, REVIEW |
| unknown | anything else | `TRUST_POLICY_UNRESOLVED`, REVIEW |
| own | AWS services, a role or user in the same input, your own account | nothing |

An account is yours only if it is in `trust.own_accounts` of the policy file, or
comes from `data.aws_caller_identity.<name>.account_id` where that data block has
no `provider` argument. A literal account ID is never assumed to be yours, also
not in plan mode: a role that names your own account root needs review until the
account is listed.

Recognized narrowing conditions are `StringEquals`, `StringLike`, `ArnEquals`
and `ArnLike` on `aws:PrincipalOrgID`, `aws:PrincipalAccount`,
`aws:PrincipalArn`, `aws:SourceAccount`, `aws:SourceArn`, `aws:SourceOwner` and `kms:CallerAccount`
with literal values. A `*` value or a wildcard account cancels the narrowing.
Everything else gives unknown: `...IfExists`, negated operators, `Null`,
`ForAllValues`/`ForAnyValue`, `aws:SourceIp`, MFA keys, `kms:ViaService`,
and `sts:ExternalId` on its own. `NotPrincipal`, `NotAction`,
partial wildcards in a principal, SAML and other OIDC providers are unknown too.
An Allow with `IpAddress` on `aws:SourceIp` that holds every IPv4 or every IPv6 address (`0.0.0.0/0`, `::/0`, or both
halves) is open to anyone, in every policy. Letting in the other IP version too, or removing such a condition, is new access.
Deny statements do not lower an Allow; `IAM_DENY_NOT_EVALUATED` is reported.

Source forms: heredoc JSON, literal JSON, `jsonencode`, and
`data.aws_iam_policy_document` with `statement`, `principals`, `condition`,
`effect` and `actions`. `source_policy_documents`,
`override_policy_documents`, `dynamic` blocks, `minified_json`, variables,
module outputs and functions give `TRUST_POLICY_UNRESOLVED`. A variable
default is used only when the whole attribute is the variable. In a plan, a
trust policy that is unknown until apply is unresolved. A role with no
`assume_role_policy` attribute at all gets no note.

An unreadable trust policy does not block a change that leaves it alone: when
the expression and every local, policy document and resource it refers to are
identical on both sides and the change adds no node, link or finding, the note
stays visible but does not require review. This is never assumed when the
expression, or anything it refers to, uses a variable (a `.tfvars` file or
`-var` can set it), a function other than `jsonencode` (`file`,
`templatefile`), any other data source such as `local_file`, or a module
output, and never for plans. Those always need review. The same holds when a
`${...}` contains anything other than a plain `local.name`, resource or policy
document reference: `local["p"]`, `(local).p` and similar spellings are valid
Terraform that is not followed, so they are never treated as unchanged.

A value is used only when it looks like what it should be. An action must be `*`
or `service:Name`, a service principal must end in `.amazonaws.com`, and a
condition operator and key must be plain names. `toset([...])`, `concat(...)`,
`format(...)`, `lower(...)` and any other computed action, effect, principal or
condition value in a policy document gives unknown, never "no relevant action".

A public trust finding is identified by its principals and condition values too,
so removing a condition from a trust that already counted as public is new.

Each finding is identified by the role and by the exact principals and
condition values of its statement, so a wider grant to a party that was already
trusted (a role to its whole account, one repository to the owner) is a new
finding. A trusted account or organization accepts a finding only when every
principal in that statement that is not your own is trusted. A role with a
`provider` alias has no known own account.

### More access for an AWS service

An AWS service such as `events.amazonaws.com` counts as your own, so that it is let in is no finding. It works for every
AWS customer, though. When a policy that was there before lets the same service do more, the finding `weaker_protection`
(medium, REVIEW) says so: a condition such as `aws:SourceArn` or `aws:SourceAccount` was removed or got another or a wider
value, an action was added, or (S3) more of the bucket can be used. This holds for role trust and for S3, KMS, SNS, SQS,
Secrets Manager and ECR policies. A statement that newly lets in `cloudfront.amazonaws.com` on a bucket or a key without such
a condition is reported too, because every CloudFront distribution then counts. Another service that is let in for the first
time gives no finding, with or without a condition.

### Access that only becomes narrower

This applies to role trust and to KMS, SNS, SQS, Secrets Manager and ECR
policies. Access in the new version is not reported as new when the old version
of the same resource provably allowed it already, for example when `"*"` becomes
one named account. The old statement must cover the principals, actions and
resources, and each of its conditions must still be there with the same or a
narrower value. Anything unresolved, `NotAction`, `NotPrincipal`, `NotResource`,
another condition operator, a service principal or a `Deny` in the policy keeps
the normal comparison. Every wider grant is still reported.

### KMS key and SNS topic policies

`aws_kms_key`, `aws_sns_topic`, `aws_kms_key_policy` and `aws_sns_topic_policy`
are no longer inert. Their `policy` is read with the same evaluator as role
trust (same audiences, conditions, source forms and own-account rules). They
give findings only; there are no key or topic nodes in the graph.

| Policy lets in | KMS key | SNS topic |
|---|---|---|
| anyone, for a relevant action | `public_kms_policy`, critical, BLOCK | `public_sns_policy`, high, REVIEW |
| anyone, only for other actions (for example `kms:DescribeKey`) | `open_kms_policy`, medium, REVIEW | `open_sns_policy`, medium, REVIEW |
| another account, for any action | `external_kms_policy`, high, REVIEW | `external_sns_policy`, high, REVIEW |
| anyone who meets a recognized condition, for any action | `restricted_kms_policy`, medium, REVIEW | `restricted_sns_policy`, medium, REVIEW |
| cannot be decided | `RESOURCE_POLICY_UNRESOLVED`, REVIEW | same |
| your own account or an AWS service | nothing | nothing |

The action list below only decides between BLOCK and REVIEW when the policy
lets in anyone. Another account or a conditioned audience needs review for
every action, including ones AWS adds later (`kms:Sign`, `kms:Encrypt`,
`sns:RemovePermission`).

Relevant KMS actions: `Decrypt`, `ReEncrypt*`, `GenerateDataKey*`,
`CreateGrant`, `PutKeyPolicy`, `ScheduleKeyDeletion`, `DisableKey`, `kms:*`.
Relevant SNS actions: `Subscribe`, `Publish`, `AddPermission`,
`SetTopicAttributes`, `DeleteTopic`, `sns:*`. `Resource = "*"` in a key policy
means that key and is not administrator access.

A key or topic with no `policy` attribute is quiet, because AWS applies its
default policy. A `policy` that is present but null, unknown until apply or
unreadable needs review. A separate policy resource is linked by `key_id` or
`arn`; when the key or topic is not in the input or more than one matches, a
public policy is still reported and anything else gives
`UNRESOLVED_RELATIONSHIP`. When a key or topic has both an inline and a
separate policy, or two separate ones, each is evaluated and `AMBIGUOUS_CONTROL`
requires review. External and restricted findings follow the `trust` lists of
the policy file, like role trust. An unreadable key or topic policy needs review when it is new
or when the change could matter to it. Beside a neutral change that leaves it alone it is an
[old gap](#unchanged-parts-outside-coverage-inherited), as an unreadable role trust is: the answer is SAFE for this change and the policy is listed as not read.

`aws_kms_grant`, `aws_kms_replica_key`, `aws_kms_external_key` and
`aws_sns_topic_data_protection_policy` are not evaluated and require review. A
`policy` attribute on any inert type gives `UNSUPPORTED_CONTROL` and requires
review.

### SQS, Secrets Manager and ECR policies

These checks use the same audience and action matching rules as keys and topics.
The findings below apply to the public actions in the table above.

| Owner | Separate policy and link | Finding |
|---|---|---|
| `aws_sqs_queue` | `aws_sqs_queue_policy.queue_url` | `public_sqs_policy`, high, REVIEW |
| `aws_secretsmanager_secret` | `aws_secretsmanager_secret_policy.secret_arn` | `public_secret_policy`, critical, BLOCK |
| `aws_ecr_repository` | `aws_ecr_repository_policy.repository` | `public_ecr_policy`, high, REVIEW |

Queues and secrets also support inline `policy`. Use the separate policy for ECR.
The analyzer matches a direct reference or a unique queue URL, secret ARN or
repository name. Missing or ambiguous links, unknown values, variable defaults,
unexpanded blocks and module or indexed addresses need review. The same applies
to SQS `redrive_policy` and `redrive_allow_policy` when they are set, and to
`block_public_policy` on a secret policy when its value is not known.
Only access is checked. Encryption, replication and image settings are not read.
In a plan, a new queue or secret can show its own `policy` as "known after
apply"; that needs review too.
These checks add no graph paths. Only secrets get the protected removal check
among these three types.

### S3 bucket policies

A bucket policy is checked for who it lets in, like the policies above. Anonymous
object reads stay an edge in the graph. Everything else is a named finding:

| Policy lets in | Bucket marked sensitive | Other bucket |
|---|---|---|
| anyone, to write, delete, list, or change the policy, ACL or settings | BLOCK | REVIEW |
| anyone, for other actions | REVIEW | REVIEW |
| an account that is not listed under `trust` | REVIEW | REVIEW |

`restrict_public_buckets = true` suppresses unconditional public statements. A
principal that could not be read gives `RESOURCE_POLICY_UNRESOLVED`.

### More access to sensitive data

When a role, user, group or managed policy may newly read objects of a bucket that is marked as sensitive, or
more of its objects than before (`exports/*` becomes `*`, or `s3:GetObjectVersion` is added), the result is REVIEW, also when nothing on the
internet can use the role. A bucket that is new in the same change does not count. Wider conditions count as more.
Access to all storage (`Resource = "*"`) has its own finding.

### Permissions the graph does not follow

The graph follows S3 reads. Any other action a role, user, group or managed policy
newly allows is a named finding and gives REVIEW, unless it is on the short list of
harmless actions (`HARMLESS_ACTIONS` in `blastradius/security/permissions.py`:
writing logs and metrics, and similar). An action that is not on the list is never
treated as safe, so new AWS services need no update to be noticed.

When every known user of a role is a private EC2 server, ordinary permissions are a
note (`ACTIONS_NOT_MODELED`) and the SAFE text says they were not judged. Permissions
that lead to more permissions, such as `iam:*`, `iam:PassRole` and `sts:AssumeRole`,
need review for every role, and so do S3 actions such as `s3:DeleteObject` on a bucket that is marked as
sensitive. Removing or narrowing permissions gives no finding.

### Commands and removed protections

These give REVIEW when a change adds them: a `provisioner` or `data "external"`
that is new or different (the command itself is never read or run), a public access
block setting that is no longer on, and a deny statement that was removed or
changed. So do an AWS provider whose account, role or login settings differ
(directly, or through a local, a variable or a `.tfvars` file), `http_tokens` that is no longer `required`, and a different `user_data` script on an
existing server. A policy that contains only deny statements does not need review by itself.

**Scripts, in short.** When a server's start script or a command that Terraform runs comes from a
file (`file("boot.sh")`, `templatefile()`, `./deploy.sh`), a change to that file gives REVIEW
REQUIRED, the same as a change written in the Terraform file. So does a changed variable or local
that is put into the script or the command. The report names the file and the resource, never what
the file contains. Not noticed: what the script itself calls or downloads (`boot.sh` runs
`./helper.sh`), and a script outside what you gave (an upload, or a file outside the two folders);
a note then names the script. Look at those yourself. The details follow.

A start script or a command can also come from another file: `user_data = file("boot.sh")`,
`filebase64()`, `templatefile()`, a local, a variable default or a `data "template_file"` that
reads one, a `local-exec` command such as `./boot.sh`, a `remote-exec` `script`, a `file`
provisioner `source` (a file or a whole folder), an `archive_file` `source_dir`, a `data "external"`
program, or a `filemd5()`/`filesha256()` (and the other `file*` functions) in `triggers`. When such a
file is added, removed, changed or replaced by a link, the server (or the command) gets the same
REVIEW as when the text in the Terraform file changes; the message names the file and the resource,
never its contents. A changed file whose path is a part of a command text counts as read too, with
any ending and with spaces (`bash run_cmd`, `'./my scripts/deploy.sh'`), relative to the Terraform
folder, the module's folder or the command's `working_dir`.

What is put into a start script or a command is part of it: the second argument of `templatefile()`,
`vars` of a `data "template_file"`, `${var.x}` and `${local.y}` in a text or a heredoc (also through a
module input), `environment` of `local-exec` and `query` of `data "external"`. When a variable
default, a `.tfvars` value, a local or a data source behind one of them changes, the server or the
command gets REVIEW, and the message names that value.

With `--before/--after` the files are compared on disk, inside the two folders only
(at most 4096 files, each up to 4 MiB). A link is never followed, so a script that is a link,
or a larger file, always counts as changed. So does a file or folder that cannot be read, or that
disappears while the folder is listed; it matters only when a script or a command reads it. A file
name that is not UTF-8 is shown with its bytes escaped (`caf\xe9.sh`). With `--repo` and in the GitHub App, Git's object names of the files are compared,
so a script outside the Terraform folder (`../scripts/boot.sh`) is seen too. The App lists every file
of the repository. It follows links in the Terraform folder and its local modules, and links whose name, or the name of
whose folder, is written in the Terraform files; any other link counts as changed when it points to something else, and a submodule when it is another commit. A tree
that GitHub returns truncated is not checked at all, never SAFE. Only the files that differ
are kept, and links; when they do not fit (4096 entries or 256 KiB of names), none is kept and every
script that is read from a file, and every command, counts as changed. The same holds for a folder
with more than 4096 files.
`path.module` is the module's own folder; in a module input it is also read as the root folder,
because the value keeps the caller's text. When a name cannot be read completely (a variable
without a default, one set by a `.tfvars` file, or a name that a function puts together), any changed file gives
REVIEW, apart from Terraform files, documents such as `README.md`, and files that the code certainly does not use. In
two folders without a repository these are the files of the Terraform folder and of its local modules. The same
is true for a command that runs or reads a file with such a name (`${var.dir}/deploy.sh`, `bash ${var.dir}/deploy`, `-f ${var.file}`). Any
other variable in a command (`--region ${var.region}`) can stand for a file of the Terraform folder and its local modules only.
A command on the computer that runs Terraform (`local-exec`, `data "external"`) that names a folder or works in one counts for every file in
it: `cd ../app && ./deploy`, `docker build .`, `zip -r x.zip app`, `kubectl apply -k app`, `cat app/*.sql`, `terraform -chdir=app apply`. So do programs such as `make`, `npm` or `cdk`, which read
the files of their folder without naming them. The words of programs that work somewhere else, such as `kubectl get pods -n app` or
`aws sts get-caller-identity`, count only as a path with `/` or behind an option such as `--file`. The message then says that the command "can use" the file.

Limit: what a script itself reads, calls or downloads is not followed, nor is a file that a template reads with `file()`. When `boot.sh` runs
`./helper.sh` and only `helper.sh` changes, the answer stays SAFE, and so does another `.sh` file that
nothing names. The REVIEW message and the note say so.

A script outside the folders given with `--before/--after` (`../scripts/boot.sh`) is not on either
side, the same as in an upload, which has only Terraform files. There the decision stays as it is and
the note `SCRIPT_FILE_NOT_SEEN` is shown next to the result in every format (text, Markdown, JSON,
SARIF and the web view): "The script ../scripts/boot.sh is not part of what you gave. If it changed,
look at it yourself. Files that the script calls in turn are not followed either."
A plan does not show scripts reliably, so plan input does not compare them.
Pure plan input shows provisioners only for resources that the plan creates.

### Data protection on resources that stay

A change that weakens one of these settings needs REVIEW, even on a private resource.
Adding a key is fine unless it forces replacement. This includes a KMS key that is created in the same plan and has no name yet. Then the
setting must use the name of one key and nothing else. A plan does not show conditions, so one that
compares the new key's own name (`key.arn == "" ? key.arn : null`) is not noticed.
Removing it or choosing another key needs review.

| Resource | What is checked |
| --- | --- |
| RDS database | Backup retention, final snapshot and identifier, automated backups after deletion, deletion protection, storage encryption and key, master user secret KMS key, IAM authentication and logs sent to CloudWatch |
| Redshift cluster | Encryption and key, audit logging, snapshot retention, final snapshot and identifier |
| KMS key or alias | Whether the key stays enabled, rotation and its interval, time before deletion and which key an alias names |
| SQS queue and SNS topic | Encryption key, plus managed encryption and message retention for queues |
| DynamoDB table | Point-in-time recovery, deletion protection, encryption with a KMS key and which key |
| Secrets Manager secret and SSM parameter | Encryption key, secret recovery time, blocking public policies and whether a parameter stays a SecureString |
| ECR repository | Whether tags can be overwritten, scanning on push, forced deletion, encryption and key |
| EBS volume and EC2 disks | Encryption and key, final snapshot on EBS volumes, plus whether root and other disks are deleted with the server |
| S3 bucket | Forced deletion, object lock, inline object lock configuration, inline logging, inline lifecycle rules that can expire objects earlier, inline versioning and MFA for deletion |
| CloudWatch log group | Encryption key, log retention and keeping the group when Terraform removes it |

Shortening log retention needs review even though it cannot change reachability.
An omitted setting counts as its known default. Zero days keeps CloudWatch logs forever.
Disk and Redshift encryption can depend on defaults outside the files. Removing the setting,
or switching encryption off where it was omitted, then needs review. Switching it on does not. An unchanged expression
needs review only if its inputs can have changed. A reduced plan keeps the review
decision for each affected setting and leaves its values out.

### Edits that mean nothing to Terraform

These count as no change at all, also beside parts that are not read: a comment or an empty line, spaces
around the first `=` of a line, the `description` of a variable, and the order of `actions`, `resources`,
`identifiers` and condition `values` in a policy (`data "aws_iam_policy_document"` or `jsonencode` that is written
out). In a policy with computed parts it is only the order in an `Action` list that is written out, and only when nothing in the
policy can look into that list or compare it (a loop, `[0]`, `==`, or a function around it other than `jsonencode`, `merge`, `concat`, `flatten`, `tolist`
and `toset`). When other code can read the policy (`jsondecode(aws_iam_policy.p.policy)`), the order counts. A new or removed variable counts as nothing when its name is nowhere else in the code, no variable file sets
it and it has no `validation`. The order of whole statements still counts.

### Changes that cannot affect what is reachable

Many projects have parts that are not read, for example a load balancer. They ask for
review, because a change could have made them reachable. When **every** change is on this
list, that is impossible, and gaps that were there before no longer ask for review:

| Resource | Settings |
|---|---|
| Every AWS resource | `timeouts`: how long Terraform waits for AWS |
| `aws_sqs_queue` | `delay_seconds`, `visibility_timeout_seconds`, `message_retention_seconds`, `receive_wait_time_seconds`, `max_message_size` |
| `aws_cloudwatch_log_group` | `retention_in_days` |
| `aws_cloudwatch_metric_alarm` | `threshold`, `period`, `evaluation_periods`, `datapoints_to_alarm`, `alarm_description` |
| `aws_lambda_function` | `memory_size`, `timeout`, `architectures`, `description` |
| `aws_lambda_event_source_mapping` | `batch_size`, `maximum_batching_window_in_seconds` |
| `aws_instance`, `aws_launch_template`, `aws_launch_configuration` | `instance_type` |
| `aws_ebs_volume` | `size`, `type`, `iops`, `throughput` |
| `aws_db_instance` | `instance_class`, `allocated_storage`, `max_allocated_storage`, `iops`, `storage_type`, `storage_throughput`, `backup_window`, `maintenance_window` |
| `aws_rds_cluster`, `aws_rds_cluster_instance` | `preferred_backup_window` (cluster), `preferred_maintenance_window`, `instance_class` (instance) |
| `aws_db_instance`, `aws_rds_cluster` | `backup_retention_period` increasing between known positive integers up to 35 days; switching `deletion_protection` on |
| `aws_dynamodb_table` | `read_capacity`, `write_capacity`, switching `billing_mode` between `PROVISIONED` and `PAY_PER_REQUEST` ; switching on `point_in_time_recovery`, `deletion_protection_enabled` or `server_side_encryption` |
| `aws_kms_key` | switching `enable_key_rotation` on |
| `aws_ecr_repository` | switching `image_scanning_configuration.scan_on_push` on; `image_tag_mutability` to `IMMUTABLE` |
| `aws_s3_bucket_versioning` | `versioning_configuration.status` from `Suspended` (or `Disabled`) to `Enabled`, with nothing else in the block changing |
| `aws_s3_bucket` | inline `versioning.enabled` switched on, with `mfa_delete` unchanged |
| `aws_s3_bucket_public_access_block`, `aws_s3_account_public_access_block` | any of the four settings switched on |
| `aws_instance`, `aws_launch_template` | `metadata_options.http_tokens` from `optional` to `required`, with nothing else in the block changing |
| `aws_sqs_queue` | `sqs_managed_sse_enabled` from `false` to `true` |
| `aws_cloudtrail` | switching `enable_log_file_validation` on |
| `aws_elasticache_cluster`, `aws_elasticache_replication_group` | `node_type`, `maintenance_window`, `snapshot_window` |
| `aws_lb`, `aws_lb_target_group` | `idle_timeout`, `enable_deletion_protection` when it is switched on; `deregistration_delay`, `slow_start`, `health_check` |
| `aws_ecs_task_definition` | `cpu`, `memory` |
| `aws_ecs_service` | `deployment_maximum_percent`, `health_check_grace_period_seconds`, `desired_count` * |
| `aws_autoscaling_group` | `default_cooldown`, `health_check_grace_period`, `min_size` *, `max_size` *, `desired_capacity` * |
| `aws_batch_job_queue` | In Terraform files, add, change or remove `job_state_time_limit_action` blocks for `RUNNABLE` jobs. Each must specify `CANCEL`, a literal integer of 600–86400 seconds and a distinct reason of `MISCONFIGURATION:COMPUTE_ENVIRONMENT_MAX_RESOURCE` or `MISCONFIGURATION:JOB_RESOURCE_REQUIREMENT`. Switching compute environments needs review. |
| `aws_batch_compute_environment` | In Terraform files, only `desired_vcpus` * in one existing EC2 `compute_resources` block, with literal integers on both sides. Removing the count needs review. |
| `aws_rds_cluster` | In Terraform files, adding an explicit `skip_final_snapshot = false` where omitted. Enabling the skip or supplying an unresolved expression needs review. |
| `aws_appautoscaling_target` | `min_capacity` *, `max_capacity` * |
| `aws_cloudfront_distribution` | `comment`, `price_class`, positive integer changes to `default_ttl` or `max_ttl` inside existing `default_cache_behavior` or `ordered_cache_behavior` blocks; as the only change of a behavior, a stricter `viewer_protocol_policy` (`allow-all` < `redirect-to-https` < `https-only`) or a first `trusted_key_groups` where there were no key groups and no trusted signers; a higher `viewer_certificate.minimum_protocol_version` from `SSLv3` up to `TLSv1.2_2021`, with nothing else in the block changing; a new geographic restriction, more blocked countries or fewer allowed ones |
| `aws_iam_role`, `aws_kms_key`, `aws_cloudwatch_event_rule`, `aws_secretsmanager_secret`, `aws_ssm_parameter`, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule`, `aws_elasticache_replication_group`, `aws_scheduler_schedule`, `aws_api_gateway_rest_api`, `aws_apigatewayv2_api` | `description` |
| `aws_sns_topic` | `display_name` |
| `aws_budgets_budget` | `limit_amount`. Who gets the messages needs review |
| `aws_security_group` | the `description` of an `ingress` rule when nothing else in the rules changes; `egress` ** |
| `aws_vpc_security_group_egress_rule` | addresses, ports, protocol, referenced group, `description` ** |
| `aws_kinesis_stream` | `shard_count` |
| `aws_s3_bucket_website_configuration` | `index_document`, `error_document` |
| `aws_backup_plan` | the `rule_name` of a rule *** |
| `aws_cloudwatch_event_rule`, `aws_scheduler_schedule` | `schedule_expression` with a shorter `rate(...)` |
| `aws_cloudwatch_event_rule` | another hour or minute in a `cron(...)` for the same days (these rules run in UTC, so no day skips an hour) |
| `aws_instance` | a larger `root_block_device.volume_size`, another `volume_type`, `iops` or `throughput`, with nothing else in the block changing |
| `aws_opensearch_domain`, `aws_elasticsearch_domain` | a larger `ebs_options.volume_size`, another `volume_type`, `iops` or `throughput`, with nothing else in the block changing |
| `aws_lb_listener`, `aws_lb_listener_rule` | the `message_body` of a fixed response *** |
| policies in `jsonencode({...})` and `aws_iam_policy_document` | the name of a statement (`Sid`, `sid`) *** |
| `aws_ecr_lifecycle_policy` | the `description` of a rule *** |
| `output` blocks | `description` |
| every type | `tags` with plain names, unless a policy, a selector or a lookup reads tags |

\* only when the number is above zero before and after. From or to zero starts or stops something.

\*\* Outgoing traffic lets nobody in. Where a server may connect to is not judged, so look at this yourself.

\*\*\* Terraform files only. The text must be written out in the files, and everything around it must be
the same. A policy must be readable in full. A policy document may only be used as a whole policy: a
document that is merged with another one can replace a statement by its name.

Changing `aws_ecr_repository.image_tag_mutability` from `MUTABLE` to `IMMUTABLE` stays harmless because BlastRadius checks security and data loss, not build pipelines.

A **new** resource is also fine when it is empty and gives nobody access:

| New resource | Not covered, so it asks for review |
|---|---|
| `aws_s3_bucket`, `aws_sqs_queue`, `aws_sns_topic`, `aws_dynamodb_table`, `aws_cloudwatch_log_group` | a policy, an ACL, a website, copied data, a stream, a tag that marks sensitive data |
| `aws_s3_bucket_public_access_block` | any of the four settings that is not `true` |
| `aws_s3_bucket_versioning` | a status that is not `Enabled`, MFA delete, `count`, `for_each` or `expected_bucket_owner`. In Terraform files it is quiet only while every resource of the type is new |
| `aws_s3_account_public_access_block` | any of the four settings that is not `true`, or an `account_id` |
| `aws_shield_protection` | any setting other than its name, the resource and tags |
| `aws_route53_zone` | a `vpc`, or any setting other than its name, comment, `force_destroy`, `delegation_set_id` and tags |
| `aws_iam_group` | any setting other than its name and path. Its members and policies are resources of their own, and those need review |
| `aws_cloudfront_origin_access_control` | any setting other than its name, description, origin type and signing settings. Attaching it to an origin needs review |
| `aws_s3_bucket_server_side_encryption_configuration` | a bucket that is not new in the same change. In a plan its name must be known: write `aws_s3_bucket.x.bucket`, not `.id`. In a plan it may also be for a bucket that stays, when AWS reported that bucket encrypted with S3 keys (`AES256`) and the new rule is the same `AES256` and nothing else |
| `aws_cloudwatch_metric_alarm` | an action that is not an SNS topic, or in a plan is not known yet |
| `random_id`, `random_string`, `random_pet`, `random_integer` | `keepers` |

Some types give nobody access, whatever is changed, added or removed in them: DNS records (`aws_route53_record`,
`netlify_dns_record`, `google_dns_record_set`) of the type `A`, `AAAA` or `CNAME`, log queries, dashboards,
placement and resource groups, health checks, certificate validations and Athena queries, and monitors,
dashboards, checks and pauses in Datadog, New Relic, Grafana and similar services. A record can be wrong, but who may
connect is decided elsewhere. These need review all the same:

* any other type of record, or one that is not written down: `NS`, `DS`, `MX`, `CAA` and `TXT` can give another
  party a right over the domain, its mail or its certificates;
* a `CNAME` that looks like such a proof (a part of a name that starts with `_`, DKIM, a certificate or domain verification), or whose
  name does not start with a written word;
* a monitor, dashboard or check when anything but its name, title, type, query, tags, priority or thresholds is edited,
  or when a new one has an e-mail address or a value from elsewhere: someone else may get its messages;
* anything with a `provisioner`.

In a plan, a setting written in a `dynamic` block is found through its values. One case cannot be
seen: a `dynamic` block of a new bucket whose *number* is known only after apply. Terraform files show it.

One change outside these lists and every gap asks for review again: another new resource, a
removed, replaced, moved or imported one, another setting, a value not known until apply, or a changed
output. A shorter backup period, switching backups on or off, switching deletion protection off, keeping no
final snapshot or no automated backups after deletion, and changing encryption need review, also when the value comes
from `for_each` or `count`, and also for a database that is known to be private, that is renamed
with a `moved` block, or that a plan replaces (almost always: a plan does not know the key of the new one). CloudFront behaviors are compared
in order. Adding a behavior or changing its origin, functions, a key group that was there, trusted signers, `min_ttl`, or the viewer rules in any other way than listed needs review. So does a looser viewer rule, a removed geographic restriction, another certificate, a security policy of 2025 (not yet a proven subset), attaching an origin access control (a bucket policy may already let the distribution read), a web ACL (it can add request headers), MFA delete, a KMS key for a bucket that exists, and `drop_invalid_header_fields` or S3 object ownership (`BucketOwnerEnforced` lets the bucket policy cover objects of other accounts). The list is `blastradius/parser/harmless.py`.

The list is used for Terraform files and for plans. In a plan, all notes about parts that
were read but are not modeled are covered too, such as an attached policy of AWS or a policy
with a condition. A policy that could not be read always asks for review. A plan must say that
it is complete (Terraform 1.8 or later). For Terraform files the rules of the next section apply.

`python -m blastradius.plan_export` looks at the full plan and passes on only yes or no, in
`blastradius_harmless_change`, and whether tags change, in `blastradius_tags_change`. A reduced plan made by an earlier version asks for review as before.

In Terraform files, a bucket policy can refer to a CloudFront distribution ARN that
the checker cannot resolve. A plain tag change can still pass when the policy document
uses only fixed `AWS:SourceArn` conditions (in any case) with distribution ARN values and nothing
else can select by tag. A dynamic condition key or a tag-based condition needs review.

In a plan, a resource with `count` or `for_each`, or one in a module, is no gap for a tag change: the plan lists
every instance with its values, so the same rule as for a plain resource applies.

A start script counts as a reader of tags when it mentions them, also in base64, and when it
cannot be read: it comes from a file, is compressed, or the plan holds only its hash. Program
code and scripts outside the input that read tags are not seen.

### The places to look at

Every project has parts that cannot be read. A review does not list all of them. It names the
edited parts that nothing here settled, most important first:

> Look at 2 places before merging (network, module that is not read): aws_wafv2_web_acl.front: rule
> changed; module.eks: version 19.11.0 -> 19.12.0. The other edits in this change need no review.

* The list comes from the same rules that decide whether a change is harmless, so the list and the answer
  cannot disagree. A place is not a danger. It says where a person still has to look.
* The words in brackets say what the places are about: permissions, network, data, what runs, a module that is
  not read, other AWS parts, Terraform setup, files, or a service that is not AWS. They come from the type of the
  resource and the settings that changed. They help to choose who looks; they are no level of danger.
* An edit of a variable or local is shown where it is used (`changed through local.rules`).
* When only services outside AWS changed, such as Fastly or Netlify, the answer says that nothing it checks
  in AWS changes and that it does not check that service. It stays a REVIEW by default.
* With [`reviewed_elsewhere.services`](cli.md#repository-policy), a SAFE headline names
  the services and up to three parts reviewed elsewhere. JSON keeps up to 200
  of them in `places_to_look`. An edit can reach a service through variables or locals.
  Unchanged readers within that service can qualify, including through locals.
  After the service edits are removed, the remaining change must pass the usual
  inheritance check, including checks on files the remaining parts may read.
  The policy note lists inherited coverage gaps. An AWS reader of a changed
  value, a command or provisioner, a duplicate definition, or an unresolved file,
  module, provider or output still needs review. Strict coverage overrides this rule.
* A changed file that the code names, or that can give the variables other values, is a place too, also a Git submodule or a link. When a part of
  the code may read any file, the headline names the changed files that were not read. When only documents, lock
  files or code of other folders changed beside, it speaks only of the files that were read.
* The same edit in several copies of a local module is one place (`also in 2 more copies of the module`).
* When every edit is harmless but something that is not read may use it, the edits themselves are named.
* Old and new values are shown only for versions, sources and numbers of copies.
* Reports list what could not be read before the change on one line. The JSON report keeps every gap in
  `coverage_diagnostics` and the places in `places_to_look`. Saved plans have no places yet: there the resources
  of the plan are named by the gaps.

### Unchanged parts outside coverage (inherited)

In HCL input (two folders or two Git revisions), a coverage gap that exists on both
sides and that the change did not touch is marked `inherited`. When every blocking
gap is inherited, a change with no finding gives

> Nothing in your change needs a review. Parts that were already there were not checked: aws_lb.

and the inherited gaps are listed. `analysis_complete` stays `false`;
`change_analysis_complete` is `true`. Plans follow
[the section above](#changes-that-cannot-affect-what-is-reachable) alone.

This applies only when the whole change is neutral:

| Rule | Detail |
|---|---|
| A change of nothing counts as neutral too | two identical inputs follow the same rules |
| No address is defined twice and there is no override file | `override.tf`, `*_override.tf` |
| No block is added, removed or renamed | resources, data sources, modules, providers, outputs, `moved`, `terraform`. Variables and locals may come and go, and so may [new resources that open nothing](#changes-that-cannot-affect-what-is-reachable). A new `output` of the root folder is fine too, unless it names a secret (`password`, `token`, `nonsensitive()` …). So is an `output` that is removed |
| A program may get a new version | see [below](#new-versions-of-a-program-or-of-the-aws-provider) |
| Only resources change, and only in `tags` / `tags_all` or a setting on the list above; a provider may change its `default_tags` | nothing else in the input may refer to that setting, or use the changed resource as a whole (`jsonencode(aws_instance.web)`); a security group description forces replacement and is not on the list |
| New and old values are literals, or are built from declared variables and locals | a value that reads a file, a resource or a data source gives REVIEW |
| A variable or local that changed is followed to every place that uses it | through other locals and through `.tfvars` files. Each place must be a tag or a setting on the list above; its description or validation does not matter |
| A changed number of copies stays above zero | the same variable is used before and after, and both defaults are above zero |
| Changed tag keys can be read | `merge()`, `tomap()`, maps and locals are followed. If a key that is not known could change, the answer is REVIEW |
| Changed tag keys have no meaning to the tool or to AWS services | not one of the [sensitive markers](#tags-that-mark-a-bucket-as-sensitive); only letters, digits, space, `_`, `-` (so not `aws:…` or `kubernetes.io/…`) |
| Nothing else in the input reads tags | any mention of tags outside a resource's own `tags`/`tags_all` (a policy condition such as `aws:ResourceTag` or `aws:PrincipalTag`, a data source filter, an expression) gives REVIEW. So does a start script, policy or filter name whose whole text is a variable |

A variable file that cannot be read, such as an encrypted `terraform.tfvars`, counts as such a gap too. It is
inherited when the file is the same on both sides and no edited part uses a variable.

A gap is then inherited only if the block it belongs to, and everything that block
refers to (resources, data sources, locals, modules, `depends_on`), is identical on
both sides apart from the listed settings. It is **not** inherited when that chain:

* contains a variable whose default or `.tfvars` value names a file;
* reads `file()`, `templatefile()` or `terraform.workspace`;
* uses `path.module`, `path.root` or `path.cwd`;
* contains a data source of the `local`, `external`, `archive`, `template`, `http`, `null` or
  `terraform` providers, which read files, run programs or fetch URLs (see below for when that is fine);
* contains a `provisioner` or `connection` block, a file attribute (for example `source`,
  `filename`, `source_dir`, `output_path`) that holds anything other than a reference to a
  managed resource, an ARN or an IAM-style path, or a literal that ends in a file extension
  such as `.json` or `.zip`, or any string that starts with `./`, `../` or `~/`, under any
  attribute name and also in a local. A file name held in a local, a variable or a module output counts.
  Settings of AWS resources that never name a file, such as the `path` of a health check or a `source_arn`, do not;
* contains a reference the reader cannot follow (it is treated as referring to everything);
* contains a module call that is not pinned and has no version range within one major version.

The program of a function (`filename` and `source_code_hash` of `aws_lambda_function` and
`aws_lambda_layer_version`) is not part of this chain, because it does not decide who may reach
what. The same is true for what an uploaded file holds (`source`, `content`, `etag` … of
`aws_s3_object`). BlastRadius never reads program code or uploaded files.

| Module source | Inherited? |
|---|---|
| Registry with an exact version (`version = "5.1.0"`) | yes |
| Git with a full 40-character commit (`?ref=<sha>`) | yes |
| Registry with a range within one major version (`~> 5.1`, `>= 5.1, < 6.0`) | yes, with the note `MODULE_VERSION_NOT_FIXED` |
| Registry with no version or a range that can reach another major version (`~> 5`, `>= 5.1.0`) | no |
| Git with a tag, a branch or no ref | no |
| Local path (`./modules/x`) | no, if the call [could not be read](#local-modules-in-source-files). A module that is read is compared like the root folder |

**A changed input of a registry module** needs review, because the module is not read. A few inputs of three
popular modules are an exception, for exact versions whose source was read: they set one harmless setting and
do nothing else there. A version range, a version that is not in the list that was read, or any other input
needs review. So does an edit inside a local module's own files; a value that your main folder passes through a
local module to such an input is followed.

| Module | Inputs | Versions |
|---|---|---|
| `terraform-aws-modules/rds/aws`, also `//modules/db_instance` | `instance_class`, `allocated_storage` (not 6.0.0 to 6.5.0), `max_allocated_storage`, `iops` | 5.0.0 to 7.2.2 |
| `terraform-aws-modules/autoscaling/aws` | `instance_type` | 6.0.0 to 9.3.2 |
| `terraform-aws-modules/lambda/aws` | `memory_size` | 4.0.0 to 8.13.4 |

**A version range.** Terraform can load a newer version of such a module at any time, also without
this change. Both sides are compared at the same moment, so what the module allows is taken to be the same.
The answer says that the version can change, and names the modules. A new name for the call, another
source, another range or a changed input needs review. So does a change that also touches a file that can
run Terraform differently, such as a workflow with `terraform init -upgrade` (only with `--repo` and in the
GitHub App, with the limits described below). Write an exact version, or set
`gate.strict_coverage: true`, when this is not enough.

**Values set outside the files.** `-var`, `TF_VAR_` settings and workspace variables are not
seen. They are taken to be the same before and after the change, because a pull request cannot
change what is outside the repository. When an inherited part uses
variables, the report says so and names them (`VARIABLE_VALUES_TAKEN_AS_UNCHANGED`). Use plan
JSON, or `gate.strict_coverage: true`, when they can differ.

**Files elsewhere in the repository.** With `--repo` and in the GitHub App, a project with
variables keeps REVIEW, and no default counts as unchanged, when the same change also touches a
file that can give the variables other values (`VARIABLE_VALUES_CAN_DIFFER`):

* a `.tfvars`, `.vars`, `.hcl` or `.env` file, a link or a submodule;
* `atlantis.yaml` and `.terraformrc`, in any folder, and `.terraform-version`, which chooses the Terraform version;
* any file that mentions `init … -upgrade`, `TF_VAR_`, `-var`, `tfvars`, `terraform`, `tofu` or `terragrunt` before
  or after the change, such as a workflow or a script;
* a YAML, JSON or TOML file in a repository that uses Terragrunt;
* a `.tf` file of a folder that calls the analyzed folder as a local module (`source = "../app"`), of a folder that
  calls such a folder, or of a local module that one of them calls. Any other changed `.tf` file counts too when
  one of these folders can read it as a text or reaches it in a way that is not followed: a template, `fileset`, a file name
  that is computed or belongs to a link, a data source such as `local_file`, a `source` that is not a plain
  text, or a module behind a linked folder.

`.md` files do not count. Nor do files with one fixed meaning for Git, GitHub or a checking tool:
`CODEOWNERS`, `.gitignore`, `.gitattributes`, `.dockerignore`, `.editorconfig`, `.secrets.baseline`, `.trivyignore`
and `.tflint.hcl`. A file that a script reads without naming Terraform
(`config/prod.json`), and commands behind a name (`$(TF) apply $(ARGS)`), are not noticed.
In a project without variables, a change of `.terraformrc`, `.terraform-version` or `atlantis.yaml` alone does not ask
for a review, although it can choose another Terraform version or another place that providers come from.
Nor is a reusable workflow that is called with `upgrade: true`, or `init` and `-upgrade` on two lines.
The same is true for a data file that only a calling module reads
(`yamldecode(file("env.yaml"))`). The GitHub App can read about 2,000 such files, but none above
256 KB ([limits](github.md)). When it cannot read them all, it keeps REVIEW. With `--before`/`--after` folders and uploads,
only the given files are seen.

With `--repo` and in the GitHub App, nothing is inherited when another file differs that the code can use (a policy
document, an archive, a file in a subfolder). To know that, we look for every way in which the code names a file: a
name, an ending (`"rules/${name}.json"`) or a folder, written out, in a variable default or a `.tfvars` file, in a local, or in a
YAML or JSON file that the code decodes; the names in a template that it fills in; and the folder of an archive or a
command. A changed file with none of these names does not count. When one name can be anything (`file(var.name)`, a name put
together by a function such as `join`), or a template or program that is used reads files itself, every changed file counts.
A changed `.tf` file is an exception: nobody gives it as the file for a certificate or a policy, so `file(var.name)` alone
does not make it count. It counts when the code has the name of such a file or lists a folder (`fileset(path.module, "**")`).
A Terraform folder with a `.tf.json` file also makes every file count.

A document does not count when Terraform certainly does not read it. Documents are `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE.md`,
`CODE_OF_CONDUCT.md`, `SUPPORT.md`, `AGENTS.md` and `CLAUDE.md` in any folder, and every `.md` file in the
top folders `docs/` and `.github/`. Any other `.md` file can be data and counts.
With `--before`/`--after` folders and uploads
other files are not compared, so the rules above are the only protection there.

With `--repo` and in the GitHub App, BlastRadius can also see that a change touches only Terraform
files that it read, `.tf` files of folders that the analyzed code does not use, and documents. A folder is used when
the code calls it as a local module. When one of the local modules could not be read, a `source` is not a
plain text, or the code names a folder or has a data source or resource that reads files (`archive_file`), every changed `.tf` file counts. A changed `.tf.json` file always counts. What Terraform reads from a file of the repository is then the same
as before, so `file()`, `path.module` and data sources that read files do not stop a gap from being
inherited. This needs certainty that no changed file is used as data. What leaves it uncertain, so that the
gap needs review:

* always: a file whose name is not written in full (`file(var.name)`, `fileset(folder, "*")`), unless its
  ending is there (`"rules/${name}.json"`, `fileset(folder, "*.json")`) or a folder name that no folder with
  Terraform files has; the name of a `.tf` or `.tfvars` file or of a lock file; a data source that runs a program
  (`external`) or that can read a file (`random`, `tls`, `time`, `null`, `archive_file`, `http` and the data sources of
  services such as GitHub, Cloudflare, Google or Datadog are accepted); and a link in the repository
  (a link such as `AGENTS.md` is fine when no `.md` name is in the code). A submodule that did not change is fine;
* when a variable file changed that somebody has to name (`envs/prod.tfvars`), also: a module that is
  not in the repository, because it can get the folder of that file;
* when a document changed, also: the name of an `.md` file, `templatefile`, a folder
  (`"${path.module}/policies"`, `"../policies"`), a `provisioner`, a resource of another provider, and
  Terraform code in `docs/`.

A registry module that looks for documents in your repository by itself, or a program of a function
that uses its own `README.md`, is not noticed. When only Terraform files changed, we also take for
granted that no template, program or module reads those `.tf` files as its data. With this certainty, a module
without an exact version (a branch, for example), a `provisioner` and a data source that fetches
a URL are inherited too, but only when they get nothing from an edited part and no tag changed: they can give
another answer tomorrow, with or without this change. A note names such modules. When the Terraform code did
not change either, gaps are inherited unless an override file or a duplicate block takes part,
or a file changed inside an unread local module
(such as one with `count = var.size`).

A pinned module that gets a path starting with `./` or `../` depends on files that are not read. It is
inherited only with this certainty. The same is true for a module with a version range. With `--repo` and in the GitHub App: when the code is the
same on both sides and another file changed, a pinned module needs review too, because it can use that
file. When you compare two folders or upload files, we do not know what else changed.

A part that is not read as a whole can be inherited (`UNSUPPORTED_RESOURCE`,
`UNEXPANDED_MODULE`), and so can a single value of a resource that could not be read: an address
range, a name, a policy, a trust policy, a link to another resource, `count` or a `dynamic` block.
What it allows is not known, but it allows the same before and after.

A change of tags is different, because a policy can give access to everything with a certain tag.
Beside such a change a policy that could not be read, or that is attached by its ARN, keeps REVIEW.
A policy with `count` or `for_each` does not, when an `aws_iam_policy_document` in the files holds all of it.
Nine common AWS policies that say nothing about tags, such as `AmazonSSMManagedInstanceCore`, are
the exception. This also holds for plans.

A gap that concerns the
whole analysis, such as a truncated path search or a `.tf.json` file, keeps REVIEW.

Not covered: a tag read by a policy, controller or automation that is not in the
analyzed folder. Set `gate.strict_coverage: true` to keep REVIEW for every gap.

### Who reads a changed tag key

A tag change stays neutral when nothing can see the keys that change. Readers of one literal key
are a policy condition key such as `aws:ResourceTag/Team` (`aws:RequestTag`, `aws:PrincipalTag`,
`s3:ExistingObjectTag`, `s3:RequestObjectTag`, compared without case), a data source filter
named `tag:Team`, a map of a data source such as `instance_tags = { Team = "a" }` or
`resource_tags`, and `aws_x.y.tags["Team"]` or `.tags_all` of a resource whose tags change
(of every resource when the provider's `default_tags` change). Such a reader of another key
does not matter. Everything else that mentions tags counts as a reader of every key:
`aws:TagKeys`, `tag:GetResources` and other permissions to read tags, a filter `tag-key`, a key
or a map from a variable or local, the whole `tags` of a resource or a data source, tags inside
a module call, a start script or an encoded text. Permissions to write tags
(`ec2:CreateTags`, `TagResource`, `Put*Tagging`) and words such as `stage` are no reader.
The rules of an `aws_ecr_lifecycle_policy` choose images by the tags of images, so they are no reader either.
A changed key that is not known, such as `(var.k) = "a"`, needs review beside any reader.
The values of `tags`, `tags_all` and `default_tags` are read too: `Team = aws_instance.web.tags["Name"]`
copies the key `Name`. In `merge`, the last layer wins: a key whose last value changes, or that
moves past a layer such as `var.tags`, counts as changed; a change of tags in which no named key
can be found needs review. An attached policy whose `policy_arn` is not one resource's `arn`,
such as `tags["Team"] == "b" ? admin : read`, is reported as not followed.

A gap about a policy that may choose by tag no longer counts again for a tag change when the
policy document, or the `jsonencode({...})` policy, is written out in the files, every condition key is a literal, and its only
expressions are `arn`, `id`, `name` or `bucket` of an `aws_*` resource. A document with a
variable, a local, a function or a template needs review.

### Numbers as text, defaults and modules without a version

Terraform converts `"30"` in a file for a number setting, so retention, backup and count rules
compare `"7"` and `"30"` as numbers. A plan that holds the text `"14"` is not converted. The
retention of a log group may also come from a variable default or a local with a literal number.

A registry module without `version` can load a new major version at any time, with or without
the change. Its gap is inherited only when the files that Terraform reads are known to be the
same (`same_files`), no tag changes, the module gets nothing that changed, and something else
changes. Otherwise it needs review, as before.

`aws_alb`, `aws_alb_listener`, `aws_alb_listener_rule`, `aws_alb_listener_certificate`,
`aws_alb_target_group` and `aws_alb_target_group_attachment` are older names of the `aws_lb`
types and follow their rules. A new `aws_dynamodb_table` without a stream, replica, restore,
import or policy holds nothing yet and is judged when new. A higher or unknown
`metadata_options.http_put_response_hop_limit` of `aws_instance` needs review: more hops let
containers on the server reach the credentials of its role. A lower one does not, but a limit of 1
needs review too: containers can then no longer reach the metadata service at all.

### New versions of a program or of the AWS provider

In Terraform files these count as neutral as well, because the network and the permissions stay
as they are:

| What changes | Condition |
|---|---|
| The image of an ECS task or of a function | same registry and repository, only the tag or the digest; everything else in `container_definitions` is equal |
| `runtime`, `filename`, `source_code_hash`, `s3_key`, `s3_object_version` of a function | the role, the handler and the layers stay the same |
| An environment value of a function | written out in the file, and its name does not sound like a secret (`API_KEY`, `DB_PASSWORD`) |
| `image_id` of a launch template or a launch configuration | an AMI ID in the file, or from a variable or a local. Not from a data source that changes, and not `ami` of an `aws_instance`, because Terraform then deletes the server |
| `version` of `hashicorp/aws` in `required_providers`, and its entry in `.terraform.lock.hcl` | the same major version |
| The version of every other provider, and `required_version` of Terraform itself | the provider keeps its `source`. Nothing else in the `terraform` block changes, such as the `backend`. A provider that is not from `hashicorp` and is called `aws` has to stay as it is |

**What a new program does is not checked.** It can use every right that is already there. The
answer says so, and the note `PROGRAM_NOT_CHECKED` names the resources. In a plan these changes
keep REVIEW when it has parts that are not analyzed.

### Inert (non-blocking) types

These resource types have no edge in the reachability model and remain listed
as `UNSUPPORTED_RESOURCE` diagnostics without making the analysis incomplete:

`aws_vpc`, `aws_subnet`, `aws_route_table`, `aws_route_table_association`, `aws_route`,
`aws_internet_gateway`, `aws_nat_gateway`, `aws_eip`, `aws_vpc_dhcp_options`,
`aws_vpc_dhcp_options_association`, `aws_flow_log`, `aws_cloudwatch_log_group`,
`aws_cloudwatch_metric_alarm`, `aws_kms_alias`, `aws_key_pair`, `aws_ebs_volume`,
`aws_ebs_snapshot`, `aws_volume_attachment`, `aws_placement_group`, `aws_db_subnet_group`,
`aws_db_parameter_group`, `aws_db_option_group`, `aws_ecr_repository`, `aws_ssm_parameter`,
`aws_s3_bucket_server_side_encryption_configuration`, `aws_acm_certificate`,
`aws_acm_certificate_validation`, `aws_route53_zone`, `aws_route53_record`, `random_string`,
`random_id`, `random_password`, `random_pet`, `null_resource`, `time_sleep`, `local_file`,
`tls_private_key`.

One setting of a bucket's encryption is checked: a bucket that loses its KMS key, gets
another key, or gets a key that is not in the analyzed configuration needs review.
A key that a plan replaces is another key. A key may be named directly, through a local or through the ARN of its alias. AWS looks up a plain
alias name in the account of whoever uploads, so that needs review. An algorithm that is
not a literal needs review when it, or anything behind it, changes.
Adding encryption, or removing the default `AES256` setting, does not.

Some more types open nothing, but a change of them can lose data, switch off encryption or stop
logs. Terraform files do not say what happens to a resource, so there these types need review like
any other that is not read. A plan does say it. There they are quiet when they are new or stay as
they are, and any other change, also removing or replacing one, asks for review
(`UNREAD_SETTING_CHANGED`):

`aws_dynamodb_table`, `aws_kinesis_stream`, `aws_s3_bucket_versioning`, `aws_s3_bucket_logging`,
`aws_s3_bucket_lifecycle_configuration`, `aws_s3_bucket_intelligent_tiering_configuration`,
`aws_rds_cluster_parameter_group`, `aws_elasticache_parameter_group`, `aws_ecs_cluster`,
`aws_cloudwatch_composite_alarm`, `aws_cloudwatch_event_rule`, `aws_cloudwatch_log_metric_filter`,
`aws_egress_only_internet_gateway`, `aws_s3_bucket_metric`,
`aws_cloudwatch_dashboard`, `aws_cloudwatch_log_stream`, `aws_elasticache_subnet_group`,
`aws_redshift_subnet_group`, `aws_autoscaling_policy`, `aws_autoscaling_schedule`,
`aws_appautoscaling_policy`, `aws_appautoscaling_scheduled_action`, `aws_budgets_budget`,
`aws_resourcegroups_group`, `aws_secretsmanager_secret_version`, `random_integer`, `random_uuid`,
`random_bytes`, `random_shuffle`, `time_static`, `time_offset`, `time_rotating`.

### Protection settings that get weaker

For the settings that are read (backups, encryption, deletion protection, final snapshots, key rotation, log
retention and so on) there are two answers. Both ask for review.

- **The new value is known and protects less**, for example `deletion_protection = false` where it was `true`.
  That is a finding of the kind `weaker_protection`, one per resource. The verdict in JSON and SARIF is
  `SECURITY REGRESSION`, and the analysis stays complete. Removing `prevent_destroy` counts too.
- **The new value is not known** (a variable, an expression, a value that the plan learns later), the setting was
  removed, or a key was changed. That is the diagnostic `UNREAD_SETTING_CHANGED`: the resource *may* lose
  protection, and the analysis is incomplete. An imported resource gets the same code in words of its own.

A reduced plan does not hold the values, so there it is always the second answer.

### Digests in a reduced plan

A reduced plan holds a digest of the settings above that a plan compares. For a secret version, a random value and a time it
holds only whether the plan changes it.

A change of only description, billing mode or capacity stays quiet. Tags do not, because a policy can
use them to decide who has access. A new lifecycle rule,
versioning, logging setting or secret version asks for review unless every bucket or secret of the
plan is new and the setting certainly belongs to one of them. The one exception is new versioning that is only switched on
(`status = "Enabled"`, no MFA delete): it needs no review, whichever bucket it is for. While its name is not known yet, only
the Terraform files can show that (`--repo` with `--plan`). An imported resource asks for review,
because it exists already, unless the plan shows `no-op` for it, and so does a table that is filled from a backup or another table. A new scaling policy or schedule,
outgoing IPv6 gateway or tiering rule always does, because it acts on something that can exist. So does a new
event rule, composite alarm, dashboard, metric filter or bucket metric, because AWS writes over one
with the same name, and a new budget, because it writes to the addresses that it names.

### Explicit exclusions

No VPC routing, public-IP prerequisite, NAT, NACL, peering, transit gateway,
security-group-to-security-group propagation, prefix-list evaluation, ALB
reachability, paths through RDS or Lambda, ECS/EKS, KMS decryption,
cross-account paths, access-point policies, service-control policies, effective
IAM authorization, drift discovery or live AWS inspection is implemented.
Non-universal public CIDRs and combinations of ranges are not expanded into
internet coverage. A complete result means complete within these rules and the
selected input; it does not mean complete AWS coverage.

## Fixed analysis budgets

| Budget | Limit | Behavior |
|---|---:|---|
| File/root input bytes | 4 MiB | HCL root cumulative; plan file individually; reject over limit |
| HCL files per root | 256 | Reject additional files. An upload and the GitHub App take 60 (`BR_MAX_FILES`), modules included |
| Resources per root/plan phase | 1,000 | Includes unsupported managed HCL resources; reject over limit |
| Plan resource entries across snapshots/config/change lists | 4,000 | Reject over limit |
| Structural values | 100,000 | Per parsed document; direct graph inputs checked together |
| Input nesting depth | 64 | Lexical guard before parser plus structural guard afterward |
| Analysis graph | 2,500 nodes / 20,000 edges | Oversized direct graphs rejected |
| Graph-builder edges | 20,000 | Stop adding new edges; `GRAPH_TRUNCATED` diagnostic |
| Paths per target | 25 | Mark `PATHS_TRUNCATED`; count becomes a lower bound |
| Paths across all targets | 500 | Mark `PATHS_TRUNCATED` |
| Path depth | 32 edges | Longer paths not enumerated; reachability retained |
| Enumeration work | 100,000 iterator steps total | Includes exhausted iterators and dead ends; mark truncation |

Regular file reads stop at the byte limit plus one, and final-component
symlink inputs are rejected. Nesting checks understand quoted strings,
comments and heredocs. The depth/value guards also apply to embedded JSON
policies. Byte limits do not guarantee a parser CPU/memory bound; hosted
workers must also enforce process limits.

Path enumeration uses lexically sorted targets/successors and iterative DFS.
A deterministic breadth-first predecessor map supplies a shortest witness
before DFS explores alternatives, so dead ends cannot conceal the first
reachable target merely by delaying the first path yield. BFS and reachability
work are linear in the bounded graph size and are separate from the DFS work
counter. Exact threshold hits conservatively mark truncation even if no further
paths exist. No call to `networkx.all_simple_paths` remains in the analyzer.

## Additive Python contracts

All existing constructor arguments and existing model fields remain usable.

```python
@dataclass(frozen=True)
class Diagnostic:
    code: str
    message: str
    severity: str = "warning"
    resource: str = ""
    attribute: str = ""
    source_file: str = ""
    blocks_analysis: bool = True

# ParsedConfig
diagnostics: list[Diagnostic]       # new list per instance
complete: bool                     # property: no blocking diagnostics

# AnalysisResult
diagnostics: list[Diagnostic]       # parser/coverage plus graph/path diagnostics
paths_truncated: bool = False
path_work: int = 0                  # DFS iterator work, not total runtime
complete: bool                     # no blocking diagnostics or path truncation

# GraphEdge
confidence: str = "modeled"
category: str = "reachability"
source_file: str = ""
remediation: str = ""

# GraphDiff
complete: bool                     # before.complete and after.complete
# Verdict.INCOMPLETE.value == "INCOMPLETE ANALYSIS"
```

`parse_*` adapters populate config diagnostics. A directly constructed
`ParsedConfig` contains only caller-supplied diagnostics until
`config_diagnostics(config)` or `build_graph(config)` validates it. Use the
`AnalysisResult.complete` property for downstream gating, not the default
empty list on an unvalidated hand-built config.

`build_graph` stores diagnostics and sanitized `source_files` in graph metadata.
`analyze` copies diagnostics to its result; it does not mutate the config.
Missing source evidence uses an empty string rather than guessed locations.

### JSON and SARIF contracts

CLI JSON adds:

```json
{
  "analysis_complete": false,
  "change_analysis_complete": false,
  "analysis": {
    "before": {"complete": true, "paths_truncated": false, "path_work": 0},
    "after": {"complete": false, "paths_truncated": false, "path_work": 0}
  },
  "coverage_diagnostics": [{
    "phase": "after",
    "code": "UNKNOWN_PLAN_VALUE",
    "message": "Plan contains an unknown security-relevant value.",
    "severity": "warning",
    "resource": "aws_security_group.web",
    "attribute": "ingress",
    "source_file": "plan.json",
    "blocks_analysis": true,
    "inherited": false
  }],
  "edge_evidence": []
}
```

`edge_evidence` contains serialized newly added `GraphEdge` values, including
legacy evidence and new properties. Existing keys, including the legacy
`diagnostics` list of source/transport strings, remain unchanged. JSON and
SARIF stdout remain one parseable document on successful analysis.

SARIF rule BR005 reports each new direct exposure. SARIF adds rule BR004, one result per phase/diagnostic, structured diagnostic
properties, `runs[0].properties.verdict`, `analysisComplete`, `changeAnalysisComplete`, and `pathsTruncated`.
Attack-path results include `properties.edgeEvidence`. Physical locations are
relative file paths; logical locations preserve resource addresses.

UI/service consumers must display incompleteness independently of the score or
path count. A REVIEW result has legacy `passed=True` and exit 0 unless strict
review gating is selected; do not equate `passed` with coverage completeness.

## Public network ranges

Every public range a security group lets in is recorded as a fact per port,
including ranges split over several `ingress` blocks or standalone rules. The
graph and the score still treat a rule as public only from `/8` (IPv4) or `/16`
(IPv6); smaller new ranges are gated by the `network` limits in
[repository policy](cli.md#repository-policy). Not covered: prefix lists,
security-group-to-security-group rules, network ACLs and `aws_vpc_security_group_ingress_rule`
ranges that are not literal. A group with more than 200 public rules gives
`INGRESS_FACT_LIMIT` and REVIEW.

## Verification and integration boundary

Meaningful regression cases live in `tests/test_engine_hardening.py` and
`tests/test_coverage.py`. They cover public-access-block flag distinctions,
bucket scoping, conditional policies, anonymous principals, wildcard actions,
object resource scope, write-only IAM evidence, unknown plan values, malformed
policies and plan structures, duplicate addresses, unresolved relationships,
isolated/concurrent analyses, deterministic traversal, exponential dead ends,
depth/output/work/edge budgets, default byte/file/resource/value budgets,
symlinks, diagnostics in all CLI formats, strict review exits, and path privacy.

The original 239 tests remain unchanged, including the safe score 100, vulnerable
single critical path, remediation, plan relinking, CLI, report and demo fixtures.

Run:

```sh
python -m pytest -o addopts='' -q
ruff check blastradius/parser blastradius/graph \
  blastradius/security/{decision,explain,rules,risk_score}.py \
  blastradius/{cli,report,sarif}.py \
  tests/test_engine_hardening.py tests/test_coverage.py
mypy --follow-imports=silent --ignore-missing-imports \
  blastradius/parser blastradius/graph \
  blastradius/security/{decision,explain,rules,risk_score}.py \
  blastradius/{cli,report,sarif}.py
python -m pip wheel . --no-deps --wheel-dir dist
```

Mypy checks the engine modules under the repository's existing dynamic typing;
untyped third-party dependencies are ignored. No new runtime dependencies or
changes to project packaging are required. This handoff owns only the engine,
the two new regression files and these docs. Parent integration owns server/UI
serialization, public onboarding behavior, final UI-driven tests, deployment,
PR publication and the environment blueprint.
