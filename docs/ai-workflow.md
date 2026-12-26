# Check an assistant's Terraform edit

The assistant can propose edits. Only the BlastRadius engine decides.
The [MCP tools](mcp.md) read files. Your editor saves the changes.

Install the [MCP extra](mcp.md#install). From the checkout, run

```sh
python scripts/demo_ai_workflow.py
```

The script talks to the local MCP server over stdio. No AI model runs.
It uses saved examples for both edits. It opens no pull request.

1. **Propose a change.** The starting point is `examples/safe`. In
   `examples/vulnerable`, line 28 of `main.tf` opens SSH to `0.0.0.0/0`.
2. **Check through MCP.** The script calls `check_directories` on these folders.
   For a live edit, ask the assistant to call `check_working_tree` against
   `HEAD` after saving.
3. **Read the finding.** The report gives a stable ID, a resource and a scope.
   Here the rule exposes TCP port 22 on `aws_security_group.web`.
4. **Correct the edit.** Ask the assistant to restore `10.0.0.0/24` for SSH.
   Keep a copy of the proposal. The script uses `examples/safe` as the correction.
5. **Check again.** `compare_correction` checks both versions against the
   same baseline. The policy stays the same.
6. **Review the evidence.** Match the ID to the original finding. Check for
   new and remaining findings. If the engine could not read the correction,
   a missing finding may still exist. REVIEW REQUIRED needs human review.
7. **Repeat in the pull request.** Run the [GitHub check](github-actions.md)
   on the base and head revisions. Use the same engine and base policy.
   Check that the committed files include the correction.

These lines came from the demo run.

```text
2. MCP decision: BLOCK CHANGE
3. br1-cd6a35bf037fbdbdf75f54aa SSH access is open to the whole internet on aws_security_group.web
4. Restore the SSH range from examples/safe.
5. Second decision: SAFE TO MERGE
6. new []
6. resolved ['br1-cd6a35bf037fbdbdf75f54aa']
6. still_present []
A finding that disappears does not prove the deployed infrastructure is safe.
```

SAFE TO MERGE applies only within [engine coverage](coverage.md).
