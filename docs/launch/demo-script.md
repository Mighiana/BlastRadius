# Five-minute demo script

For the public website. Nothing to prepare except a browser. The shorter
[command-line version and the wording rules](../demo-sales.md) also apply here:
never say "secure", say "no new blocking problem found in the parts it reads".

Open [the demo](https://blastradius-hulf.onrender.com/demo) five minutes before
you start. The first load can take about a minute.

| Time | Show | Say |
|---|---|---|
| 0:00 | Start page | "A Terraform diff shows what changed. This shows what became reachable." |
| 0:30 | Demo, **Public SSH exposure**, state **Before** | "A small AWS setup. The server is only open to a private network. The bucket holds customer data." |
| 1:00 | **Risky change** | "Someone changes one address range. One line. The decision is BLOCK CHANGE." |
| 1:30 | Click through the steps of the path | "Internet, security group, server, role, bucket. Each step shows the setting behind it. This is a modeled path. It does not prove that an attack works." |
| 2:30 | **After the fix** | "The proposed patch was analyzed again. The new path is gone. A person still decides if this address range is right." |
| 3:00 | Example **Overly broad IAM permission** | "Here the open port is on purpose. The problem is the permission. Closing ports would be the wrong fix." |
| 3:30 | Example **Address range set somewhere else** | "Here it cannot know the answer. So it asks for a review and does not guess." |
| 4:00 | Example **Larger server** | "And an ordinary change passes. A tool that blocks everything gets switched off." |
| 4:20 | Report downloads | "The result can go into the pull request, as a file or through the GitHub Action." |
| 4:40 | Stop and ask | "Think of your last difficult Terraform review. Would this have helped? What was missing?" |

## Likely questions

| Question | Honest answer |
|---|---|
| Do you need our AWS keys? | No. It reads Terraform files or a saved plan. |
| Do we already have this with Checkov or Trivy? | Those find risky settings with far more rules and more clouds. BlastRadius compares two versions and shows new paths. You can run both. See the [comparison](comparison.md). |
| Does it work with modules? | Local modules (`./modules/x`), yes. Remote modules need a saved plan; from source files alone they need a review. |
| Is SAFE a guarantee? | No. It means no new blocking problem in the parts it reads. |
| Does AI decide? | No. Fixed rules decide. |
| Who uses it? | It is a beta. Do not name customers unless they agreed in writing. |

If something fails during the demo, say so and show the error. Then use the
[customer sample](../customer-samples.md), which is stored in the repository.
