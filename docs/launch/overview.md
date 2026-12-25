# BlastRadius in one page

**See what your Terraform changes make reachable before you merge.**

## The problem

A pull request can change one line and open a path from the internet to customer
data. The diff shows the line. It does not show the path, because the path runs
through a security group, a server, a role and a bucket in different files. AI
assistants now write more of this code, so there is more to review.

## What it does

BlastRadius compares the Terraform you have with the Terraform you want. It
follows the connections between supported AWS resources and gives one decision:

| Decision | Meaning |
|---|---|
| BLOCK CHANGE | The change opens something the policy does not allow, for example a new path from the internet to data marked sensitive |
| REVIEW REQUIRED | A person must look. This is also the answer when a part could not be understood |
| SAFE TO MERGE | No new blocking problem was found in the parts BlastRadius reads. It is not proof that the infrastructure is secure |

Each path comes with the setting that causes each step. For some problems it
suggests a patch, and it analyzes the patched files again before calling the fix
checked.

## What makes it different

- **It judges the change.** Problems that were already there stay visible, but they do not block an unrelated change.
- **It says when it does not know.** An unreadable value gives REVIEW REQUIRED, never a silent pass.
- **The same input gives the same answer.** Rules decide. AI can read and explain a result through the local MCP server, but it cannot change it.
- **It needs no AWS access.** It reads files or a saved plan and never runs Terraform.

## Who it is for

Teams that keep AWS infrastructure in Terraform, review it in pull requests and
have no security engineer for every change. These are assumptions to test, see
the [buyer hypotheses](../buyer-personas.md).

## Where it does not fit yet

- Azure, Google Cloud and other tools than Terraform
- Setups built mostly from remote modules, unless you check a saved plan. In a first plan, some links between `for_each` resources still need a review
- Checks of live AWS accounts, complete IAM evaluation and network routing
- Companies that need SAML, self-service payments or an availability guarantee

The [coverage page](../coverage.md) is the exact list.

## Ways to use it

Web workspace, command line, GitHub Action, GitHub App and a local MCP server for
AI coding assistants. The product is a beta. Payments are switched off, and paid
prices are proposals.

Try it without an account: [public demo](https://blastradius-hulf.onrender.com/demo).
The first load can take about a minute.
