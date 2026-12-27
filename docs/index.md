# Documentation

Start with [getting started](getting-started.md) or the
[product overview](../README.md). The [readiness assessment](readiness.md)
separates verified implementation, external configuration and launch blockers.

| Topic requested by the product brief | Guide |
| --- | --- |
| What is checked, in simple words | [What is checked](what-is-checked.md) |
| Check merged Terraform changes locally | [Replay](replay.md) |
| Getting started | [Local application and CLI](getting-started.md) |
| Architecture and schema | [Architecture](architecture.md) |
| Security model | [AWS model and decision semantics](security-model.md) |
| Supported resources | [AWS services](aws-services.md), [Coverage, diagnostics and budgets](coverage.md) |
| GitHub | [GitHub App setup](github.md), [Hosted beta owner worksheet](github-app-owner-setup.md), [Actions onboarding](github-actions.md) |
| CLI | [Inputs, output formats and exits](cli.md) |
| Performance | [Analysis engine benchmark](performance.md) |
| MCP | [Local checks from a coding assistant](mcp.md), [AI workflow](ai-workflow.md) |
| API | [Routes, configuration and errors](api.md) |
| Private beta | [Tester welcome](beta-welcome.md), [per-tester checklist](private-beta-checklist.md), [tester tracking](beta-tester-tracking.md), [Google sign-in for testers](oidc-beta-testers.md), [eleven feedback questions](beta-feedback-form.md) |
| Commercial beta | [Customer guide](beta-guide.md), [interest/feedback/operator API](beta-api.md) |
| Customer validation | [Synthetic samples](customer-samples.md), [demo scripts](demo-sales.md), [interview](customer-interview.md), [buyer hypotheses](buyer-personas.md) |
| Launch material | [One-page overview](launch/overview.md), [five-minute demo](launch/demo-script.md), [comparison](launch/comparison.md), [launch checklist](launch/checklist.md) |
| Policies | [Trusted policy and inheritance](policy.md), [Preview a policy change](policy-preview.md) |
| Reports | [JSON, SARIF and saved comparisons](report-format.md), [Evidence and exports](reports.md), [plain explanations](explanations.md), [sample report](sample-report.md) |
| Deployment | [Containers, migration and ingress](deployment.md), [Backup and restore](backup-restore.md) |
| Authentication | [OIDC, sessions, CSRF and email](auth.md) |
| Organizations | [Workspaces, roles, invitations and projects](organizations.md) |
| Pricing | [Plans, entitlements and operator grants](billing.md) |
| Billing future | [Disabled payment boundary](billing-future.md), [design without a provider](billing-design.md) |
| Limitations | [Product and model boundaries](limitations.md) |
| Security | [Threat model](threat-model.md), [vulnerability reporting](../SECURITY.md) |

## Operating and contributing

[Operations and administration](operations.md) · [Data lifecycle](data-lifecycle.md) ·
[Backup and restore](backup-restore.md) ·
[Owner setup checklist](owner-setup.md) · [GitHub App owner worksheet](github-app-owner-setup.md) · [Deployment choices](deployment-patterns.md) ·
[Container security evidence](container-security.md) ·
[Frontend contract](frontend.md) · [Integration acceptance](release-integration.md) ·
[Development environment](environment-development.md) ·
[Devin preview](environment-preview.md) ·
[Test environment](environment-test.md) · [Production environment](environment-production.md) ·
[Contributor guide](../CONTRIBUTING.md) · [Roadmap](roadmap.md)

The [guided demo](demo.md) and [public Streamlit demo guide](legacy-demo.md) remain
separate from the private application. The [GitHub App design](github-app-design.md) (and the proposal for [plan checks](github-app-plan-checks-design.md))
records historical design context; [github.md](github.md) is authoritative.

## Legal review required

[Privacy](privacy.md), [terms](terms.md), [billing terms](billing-terms.md) and
[support](support.md) are **LEGAL REVIEW templates**. Before commercial launch,
the operator must approve the legal entity, jurisdiction, support/security
contacts, subprocessors, data processing terms, retention/deletion promises and
incident-response obligations. Proposed paid plans do not activate payments.
