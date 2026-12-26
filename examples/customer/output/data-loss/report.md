<!-- blastradius-report -->
## BlastRadius Security Check

**Decision: ⚠ REVIEW REQUIRED**

aws\_rds\_cluster\_instance.orders is replaced. Review this before merging.

**Security score:** 100 → 100

**New exposures:**
- **HIGH** aws\_rds\_cluster\_instance.orders is replaced. Terraform destroys the old database and creates a new one. Settings forcing replacement include identifier. A snapshot omits later writes. The create\_before\_destroy option does not copy data.

No new modeled critical attack paths detected.

**Responsible infrastructure change:**
identifier          = "sample-orders-1" -&gt; identifier          = "sample-orders-2"

**Recommendation:**
Run terraform plan, back up or migrate the data first, or revert the setting that forces replacement.

Analysis coverage: complete within documented model

<details><summary>What was not analyzed, and what was assumed</summary>

- [UNSUPPORTED_RESOURCE] Checked for direct public access only; paths through servers are not modeled: aws\_rds\_cluster\_instance

**Outside current model coverage:** aws\_rds\_cluster\_instance

</details>

_Simplified static AWS model, not proof of infrastructure safety. Unsupported relationships and unknown values can hide paths. No AWS access or deployment._