# 🛡 IAM Policy Analyzer

© 2026 Imudaypamu · Source: [github.com/Imudaypamu/iam-policy-analyzer](https://github.com/Imudaypamu/iam-policy-analyzer)

![VS Code](https://img.shields.io/badge/VS%20Code-%5E1.85-007ACC?logo=visualstudiocode) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen) ![AWS](https://img.shields.io/badge/AWS-IAM-FF9900?logo=amazonaws&logoColor=white)

**Catch over-privileged AWS IAM policies before they reach production.** IAM Policy Analyzer reviews identity, resource (bucket) and trust policies as you type. It flags admin wildcards, privilege-escalation combinations, S3 ARNs that silently never match, public principals and risky trust relationships. A dashboard shows an access-level matrix, a security score and a request simulator.

Works fully offline. No AWS credentials needed.

---

## Features

### 🔍 Inline diagnostics and quick fixes
Open any `.json` policy, CloudFormation template or Terraform file with `<<EOF` policy heredocs. Findings show up in the editor and the Problems panel.
- **Quick fix**: add the missing `"Version": "2012-10-17"`.
- **Quick fix**: add the missing bucket ARN or `/*` object ARN for S3 actions.
- **Hover** any action (`"s3:PutBucketPolicy"`) to see its access level and wildcard warnings.

### <a name="checks"></a>✅ Checks
| Code | Severity | Check |
|---|---|---|
| IAM000 | critical | Invalid Effect, missing Action or Resource |
| IAM001 | critical | `"Action": "*"` / full administrator access |
| IAM002 | serious | Service-wide wildcards (`s3:*`, `glue:*`) |
| IAM003 | warning | Write / permission actions on `"Resource": "*"` |
| IAM004 | critical | `iam:PassRole` on `*` and **16 privilege-escalation paths** (CreatePolicyVersion, AttachRolePolicy, PassRole + Lambda/EC2/Glue/CloudFormation/SageMaker/EMR, UpdateAssumeRolePolicy…) |
| IAM005 | serious | `Allow` + `NotAction` |
| IAM006 | warning | `Allow` + `NotResource` |
| IAM007 | critical | Public principal `"*"` without conditions |
| IAM008 | serious | **S3 ARN mismatch**: `s3:ListBucket` on `bucket/*`, or `s3:GetObject` on the bucket ARN |
| IAM009 | warning | Missing or old policy `Version` |
| IAM010 | serious | Secrets, KMS, SSM and S3 data reads on `*` |
| IAM011 | warning | Destructive actions without resource scoping |
| IAM012 | warning | Malformed action names |
| IAM013 | warning | Duplicate `Sid` |
| IAM014 | serious | Cross-account `sts:AssumeRole` without `sts:ExternalId` |
| IAM015 | warning | `arn:aws:s3:::*` (all buckets) |
| IAM016 | critical | Federated (OIDC/SAML) trust without `aud`/`sub` conditions |
| IAM017 | info | Bucket policy does not enforce TLS (`aws:SecureTransport`) |

### 📊 Dashboard
- **Security score** gauge (0–100) and severity breakdown.
- **Access-level matrix**: service × List / Read / Write / Permissions / Tagging, marking access on *all* resources vs specific ARNs.
- **Privilege-escalation paths** with the exact actions and statements that enable them.
- **Statements table** with wildcard highlighting, principals and conditions. Click a row to jump to the source.
- **Request simulator**: evaluate `action + resource ARN` with AWS logic (explicit deny → allow → implicit deny), with a per-statement match trace.
- **Workspace scan**: every policy in `*.json` / `*.tf`, ranked by score.

## Commands
| Command | Description |
|---|---|
| `IAM Policy Analyzer: Analyze IAM Policy in This File` | Dashboard for the current file (also in the editor title and Explorer menus) |
| `IAM Policy Analyzer: Scan Workspace Policies` | Rank every policy in the workspace |
| `IAM Policy Analyzer: Open IAM Policy Analyzer` | Paste a policy |
| `IAM Policy Analyzer: Open Sample Policy` | Analyze the bundled data-engineer role |

## Settings
| Setting | Default | Description |
|---|---|---|
| `iamAnalyzer.diagnostics` | `true` | Show findings in the Problems panel |
| `iamAnalyzer.minSeverity` | `warning` | Lowest severity reported as a diagnostic |
| `iamAnalyzer.maxFiles` | `4000` | Workspace scan limit |

## Samples
- [`data-engineer-role-policy.json`](samples/data-engineer-role-policy.json): Glue + PassRole escalation, S3 ARN mismatches, secrets on `*`.
- [`reports-bucket-policy.json`](samples/reports-bucket-policy.json): public read bucket policy.
- [`deploy-role-trust-policy.json`](samples/deploy-role-trust-policy.json): GitHub OIDC and cross-account trust without conditions.
- [`iam_policies.tf`](samples/iam_policies.tf): Terraform heredocs, one least-privilege and one break-glass policy.

## Limitations
Static analysis only. Conditions are shown, not evaluated. SCPs, permission boundaries and session policies are not combined. Use it alongside IAM Access Analyzer.

<!-- common:start -->
## Installation

**From a release (recommended)**

1. Download `iam-policy-analyzer-x.y.z.vsix` from the [Releases](https://github.com/Imudaypamu/iam-policy-analyzer/releases) page.
2. In VS Code, open the Extensions view → `⋯` menu → **Install from VSIX…** and pick the file.
   Or from a terminal: `code --install-extension iam-policy-analyzer-1.0.0.vsix`

**From source**

```bash
git clone https://github.com/Imudaypamu/iam-policy-analyzer.git
cd iam-policy-analyzer
code .        # then press F5 to launch an Extension Development Host
```

The extension is written in plain JavaScript with **zero runtime dependencies**. There's no `npm install` and no build step.

## Development

| Task | Command |
|---|---|
| Run unit tests | `node test/run.js` (or `npm test`) |
| Debug the extension | Open the folder in VS Code and press **F5** |
| Build a `.vsix` | `npx @vscode/vsce package` |
| Publish to the Marketplace | `npx @vscode/vsce publish` (requires a publisher + PAT) |

Project layout:

```
extension.js      # activation, commands, providers
lib/              # analysis engine (unit-tested, no VS Code dependency) + webview helper
media/            # dashboard UI: app.js, ui.css and charts.js (self-contained SVG charts, no CDN)
samples/          # example inputs to try the extension instantly
test/             # zero-dependency unit tests
```

## Branching model

| Branch | Purpose |
|---|---|
| `main` | Stable, released code. Every commit is tagged and shippable. |
| `develop` | Integration branch. Feature branches merge here first. |
| `release` | Release staging: version bumps, changelog and final QA before merging into `main`. |

Workflow: `feature/*` → `develop` → `release` → `main` (tagged `vX.Y.Z`).

## License

[MIT](LICENSE) · © 2026 Imudaypamu · Source: [github.com/Imudaypamu/iam-policy-analyzer](https://github.com/Imudaypamu/iam-policy-analyzer)
<!-- common:end -->
