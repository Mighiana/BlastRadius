<!-- blastradius-report -->
## BlastRadius Security Check

**Decision: 🚫 BLOCK CHANGE**

This change opens a new path from the public internet to data marked sensitive.

**Security score:** 100 → 20
**New critical attack paths:** 1
**Newly reachable sensitive resources:** 1
**Newly internet-reachable resources:** 3

**Attack path:**
- Internet → Sample Web → Web Server → Sample App → Blastradius Synthetic Customer Data → Sensitive Data

**Responsible infrastructure change:**
cidr\_blocks = \["10.0.0.0/24"\] -&gt; cidr\_blocks = \["0.0.0.0/0"\]

**Policy:**
- Network limits in effect: IPv4 block /8, review /23; IPv6 block /16, review /47; 0 trusted range(s)
- New critical attack paths are prohibited
- New sensitive resource exposure is prohibited
- New public ingress at or above the block limit is prohibited: aws\_security\_group.web opens port 22/tcp (SSH) to 3,702,390,784 new public addresses (1.0.0.0/8, 2.0.0.0/7, 4.0.0.0/6, 8.0.0.0/7 and more)
- New public administrative ingress (SSH/RDP/all ports) is prohibited

**Recommendation:**
Restrict the public ingress CIDR before merging.

Analysis coverage: complete within documented model

_Simplified static AWS model, not proof of infrastructure safety. Unsupported relationships and unknown values can hide paths. No AWS access or deployment._

Checked fix (verified). The patched copy passed. The owner must review the patch before using it.

<details>
<summary>Proposed patch</summary>

```diff
--- a/main.tf
+++ b/main.tf
@@ -9,7 +9,7 @@
     from_port   = 22
     to_port     = 22
     protocol    = "tcp"
-    cidr_blocks = ["0.0.0.0/0"]
+    cidr_blocks = ["10.0.0.0/24"]
   }

   ingress {
```

</details>