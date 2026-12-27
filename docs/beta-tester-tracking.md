# Private-beta tester tracking

One row per tester, filled in by the operator after the first week; the last column decides the engine backlog.

| Tester | Repository structure (single root / multi-root / modules) | Terraform style (plain / count-for_each / dynamic / computed tags) | Connected GitHub? (YES/NO) | Could analyze? (YES/PARTIAL/NO) | Reached SAFE TO MERGE or BLOCK? (YES/NO) | Decision understandable? (YES/NO) | Finding correct? (YES/NO/n.a.) | Top REVIEW causes (diagnostic codes) | Would use again? (YES/MAYBE/NO) | Most important missing support |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
|  |  |  |  |  |  |  |  |  |  |  |
|  |  |  |  |  |  |  |  |  |  |  |
|  |  |  |  |  |  |  |  |  |  |  |
|  |  |  |  |  |  |  |  |  |  |  |
|  |  |  |  |  |  |  |  |  |  |  |

## Operator checklist per tester

- Grant the Starter plan (`assign-plan <workspace> pro`) when the tester has more than one repository; Free has one.
- Confirm invited e-mail on the OIDC allowlist.
- Send [beta-welcome.md](beta-welcome.md).
- After week 1 fill the row and ask the eleven questions in [beta-feedback-form.md](beta-feedback-form.md).
