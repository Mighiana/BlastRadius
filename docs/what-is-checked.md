# What BlastRadius checks

BlastRadius reads a Terraform change for AWS before it is merged and gives one of three answers:
SAFE, REVIEW or BLOCK. This page says in simple words what stands behind each answer.
Every line in a list or table below is held by a test in `tests/test_what_is_checked.py`.

## How it works

- It compares the Terraform files before the change with the files after the change.
- It can also read a saved Terraform plan (`terraform show -json`).
- It only reads. It never runs Terraform and never calls AWS.
- The same input always gives the same answer.

## What is checked

BlastRadius looks for a change that makes something easier to reach or easier to lose. The table shows examples:
each change on its own, with the default rules. Another finding beside it, or your own policy file, can change the
answer. See [policy](policy.md).

| The change | Answer |
|---|---|
| Opens a new path from the internet to a bucket that is marked as sensitive | BLOCK |
| Lets everyone read a bucket that is marked as sensitive | BLOCK |
| Lets everyone read another bucket | REVIEW |
| Lets anyone with AWS credentials assume an IAM role | BLOCK |
| Opens SSH to the whole internet, without a path to sensitive data | REVIEW |
| Makes a database publicly accessible, and its port is open to everyone | BLOCK |
| Makes a database publicly accessible, and no open port is known | REVIEW |
| Gives full administrator access | REVIEW |
| Switches off a protection, such as deletion protection of a database | REVIEW |
| Deletes a database | REVIEW |
| Moves a load balancer, which BlastRadius does not model, to another subnet | REVIEW |

A bucket is marked as sensitive by a tag that you write, for example `DataClassification = "confidential"`.
BlastRadius never looks into the bucket. The tags are listed in [coverage](coverage.md#tags-that-mark-a-bucket-as-sensitive).

## What is not checked

- BlastRadius does not look at your real AWS account. It knows only what the files or the plan say.
- A module from a registry is not downloaded. Most changed inputs of such a module need a person.
- A value that is known only when Terraform runs is not guessed. A change needs a person when that value could matter for security.
- A policy outside the input can still choose by a tag that you change, and BlastRadius cannot see that.
- Many AWS resource types are not in the model. The report names them.
- BlastRadius does not check what your programs do. In Terraform files, a change of only a Lambda function's code hash can be SAFE.
- When two folders are compared, a changed script that Terraform runs needs a person. What the script itself reads or downloads is not followed.

The full lists are in [coverage](coverage.md), [AWS services](aws-services.md) and
[limitations](limitations.md).

## What the three answers mean

| Answer | Meaning | Exit code of the command |
|---|---|---|
| SAFE | BlastRadius found nothing in your change that needs a person under your rules. | 0 |
| REVIEW | A person should look at the named places before merging. | 0, or 1 with `--fail-on-review` |
| BLOCK | The change breaks a rule and should not be merged as it is. | 1 |

- SAFE is an answer about your change, not about the whole project. An SSH port that was already open to everyone can still be open.
- With the default rules, an old part that could not be checked does not stop SAFE when your change cannot affect it. The report lists it.
- When your change could affect such a part, the answer is REVIEW, or BLOCK when the change also breaks a rule.
- REVIEW does not mean that the change is wrong. It means that BlastRadius cannot say that it is harmless.
- When BlastRadius cannot read the input at all, it gives no answer and the command ends with exit code 2.

## What the score is not

Most reports show a score from 0 to 100.

- The score alone does not tell you the answer. A change can keep the score 100 and still get REVIEW.
- A score of 100 is not proof that the infrastructure is safe.

The [security model](security-model.md) explains what the score means and what it does not mean.

## Three examples

### 1. A bigger server: SAFE

```diff
 resource "aws_instance" "web" {
-  instance_type = "t3.micro"
+  instance_type = "t3.small"
 }
```

- The size of a server changes nothing about who can reach it, so the answer is SAFE.

### 2. A database that is made publicly accessible: REVIEW

```diff
 resource "aws_db_instance" "ledger" {
-  publicly_accessible = false
+  publicly_accessible = true
 }
```

- The answer is REVIEW, and the report names the database.
- When the security group of the database also lets everyone reach its port, the answer is BLOCK.

### 3. One line that opens a path to sensitive data: BLOCK

The repository holds this example in `examples/safe` and `examples/vulnerable`. The only difference is one line:
SSH on a security group is opened to `0.0.0.0/0`. Behind that group is a server whose role can read a bucket
with customer data.

- The answer is BLOCK and the command ends with exit code 1.

```bash
python -m blastradius.cli --before examples/safe --after examples/vulnerable
```

## Read more

- [Getting started](getting-started.md): install it and run the first check.
- [Command line](cli.md): inputs, formats and exit codes.
- [Reports](reports.md) and [plain explanations](explanations.md): how to read an answer.
- [Coverage](coverage.md): the resources, the rules and the exceptions in detail.
