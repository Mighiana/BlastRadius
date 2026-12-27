<!-- blastradius-report -->
## BlastRadius Security Check

**Decision: ⚠ REVIEW REQUIRED**

Look at 2 places before merging: module.outside\_model: is new; the files of a local module: is new. The other edits in this change need no review.

**Security score:** 100 → 100 (only for what could be checked)

No new path from the internet to sensitive data was found.

**Responsible infrastructure change:**
main.tf: 4 lines added

**Policy:**
- Some parts were not checked; review them before merging.

**Recommendation:**
Review the unchecked items below (or run with a Terraform plan JSON) before merging.

Analysis coverage: INCOMPLETE
- In After files, main.tf: The content of module.outside\_model was not read: its folder is not part of this input. [UNEXPANDED_MODULE]

_Simplified static AWS model, not proof of infrastructure safety. Unsupported relationships and unknown values can hide paths. No AWS access or deployment._