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

BlastRadius looks for a change that makes something easier to reach or easier to lose.

| The change | Answer |
|---|---|
| Opens a new path from the internet to a bucket that is marked as sensitive | BLOCK |
| Lets anyone assume an IAM role | BLOCK |
| Opens SSH or another sensitive port to the whole internet | REVIEW |
| Makes a database publicly accessible | REVIEW |
| Lets everyone read a bucket | REVIEW |
| Gives full administrator access | REVIEW |
| Switches off a protection, such as deletion protection of a database | REVIEW |
| Changes a setting that BlastRadius cannot read | REVIEW |

Your own policy file can make these rules stricter. See [policy](policy.md).

## What is not checked

- BlastRadius does not look at your real AWS account. It knows only what the files or the plan say.
- A module from a registry is not downloaded, so a changed input of such a module needs a person.
- A value that is known only when Terraform runs is not guessed. The change then needs a person.
- A policy outside the input can still choose by a tag that you change, and BlastRadius cannot see that.
- Many AWS resource types are not in the model. The report names them.
- The code of your programs is not checked. A new version of a Lambda function is SAFE.
- A changed script that Terraform runs needs a person, but what that script itself reads or downloads is not followed.

The full lists are in [coverage](coverage.md), [AWS services](aws-services.md) and
[limitations](limitations.md).

## What the three answers mean

| Answer | Meaning | Exit code of the command |
|---|---|---|
| SAFE | BlastRadius found nothing in your change that needs a person. | 0 |
| REVIEW | A person should look at the named places before merging. | 0, or 1 with `--fail-on-review` |
| BLOCK | The change breaks a rule and should not be merged as it is. | 1 |

- SAFE is an answer about your change, not about the whole project.
- Parts that were already there and could not be checked do not stop SAFE. The report lists them.
- REVIEW does not mean that the change is wrong. It means that BlastRadius cannot say that it is harmless.
- When BlastRadius cannot read the input at all, it gives no answer and the command ends with exit code 2.

## What the score is not

Each report has a score from 0 to 100.

- The score does not decide the answer. A change can keep the score 100 and still get REVIEW.
- A score of 100 is not proof that the infrastructure is safe.

The [security model](security-model.md) explains how the score is counted.

## Three examples

### 1. A bigger server: SAFE

```diff
 resource "aws_instance" "web" {
-  instance_type = "t3.micro"
+  instance_type = "t3.small"
 }
```

- The size of a server changes nothing about who can reach it, so the answer is SAFE.

### 2. A database opened to the internet: REVIEW

```diff
 resource "aws_db_instance" "ledger" {
-  publicly_accessible = false
+  publicly_accessible = true
 }
```

- The answer is REVIEW, and the report names the database.

### 3. One line that opens a path to sensitive data: BLOCK

The repository holds this example in `examples/safe` and `examples/vulnerable`. The only difference is one line:
SSH on a security group is opened to `0.0.0.0/0`. Behind that group is a server whose role can read a bucket
with customer data.

- The answer is BLOCK and the command ends with exit code 1.

```bash
python -m blastradius.cli --before examples/safe --after examples/vulnerable
```

## Read more

- [Getting started](getting-started.md): the first check on your own project.
- [Command line](cli.md): inputs, formats and exit codes.
- [Reports](reports.md) and [plain explanations](explanations.md): how to read an answer.
- [Coverage](coverage.md): every rule in detail.
