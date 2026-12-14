# v0.1.0 pilot dry-run (14 Dec 2026)

Part of #30. This run checks how the CLI behaves on real public infrastructure code, not on the repo's own fixtures. It is a dry-run by a maintainer agent, not a pilot with outside users. Those are still needed before #30's pilot item is ticked.

## Setup

- The package was built from `main` with `poetry build` and installed from the wheel into a clean venv. That's how a PyPI user would get it, so it also checks the packaging.
- Windows 11, Python 3.12, Ollama with `mistral` on an RTX 4060 laptop GPU.
- `fedramp-auto scan <dir> --no-llm -b moderate` on each repo, plus one run with the LLM fallback on.

| Repo (shallow clone) | Commit | Format | Candidate files | Resources found | Resources mapped | KSI coverage (moderate) | Time |
|---|---|---|---|---|---|---|---|
| terraform-aws-modules/terraform-aws-vpc | `de96717` | Terraform | 77 `.tf` | 92 | 6 | 15.2% (5/33) | 4.6 s |
| Azure/azure-quickstart-templates (storage-account-create, key-vault-create, sql-database) | `b195596` | ARM | 9 `.json` | 5 | 2 | 12.1% (4/33) | 1.9 s |
| aws-cloudformation/aws-cloudformation-templates (`S3/`, `EC2/`) | `a0f43bc` | CloudFormation | 10 `.json` + 10 `.yaml` | 50 | 29 | 30.3% (10/33) | 1.9 s |

## What worked

- The wheel installs cleanly and the `fedramp-auto` entry point runs.
- All three formats parsed without errors. Every resource has a `source_line` and `source_end_line`, which the PR annotations rely on.
- `report.md` and `ssp.json` contain no local paths. `scan_result.json` stores absolute `source_file` paths, but `ci/annotations.py` turns them into repo-relative paths, and the webhook does not send them.
- Static-rule scans are fast (2–5 s).

## Problems found

1. **The LLM fallback can hang indefinitely: #38.** `OLLAMA_TIMEOUT` is read but never passed to `ollama.Client`, and generation length isn't capped. With the default settings (LLM on, `mistral`), the 5-resource ARM scan was still running after 15+ minutes. The same scan with `--no-llm` took 1.9 s. Because LLM-on is the default path, this should be fixed before v0.1.0.
2. **CloudFormation YAML is skipped without a warning: #39.** Only `*.json` templates are parsed. In the CloudFormation repo, 10 of 20 templates are `.yaml` and were ignored, and the scan didn't say so. Most hand-written CloudFormation is YAML (CDK `cdk.out` output is JSON, so CDK users aren't affected).
3. **Static rules miss common resource types.** That leaves coverage low on real code when the LLM is off. Unmapped types seen in this run:
   - Terraform: `aws_flow_log` (the main logging evidence for a VPC), `aws_network_acl` / `aws_network_acl_rule`, `aws_iam_policy`, `aws_iam_role_policy_attachment`, `aws_vpc_block_public_access_options`, `aws_subnet`, `aws_route_table`.
   - ARM: `Microsoft.Sql/servers`, `Microsoft.Sql/servers/databases`, `Microsoft.KeyVault/vaults/secrets`.
   - CloudFormation: `AWS::EC2::Instance`, `AWS::CloudFront::Distribution`, `AWS::Lambda::Function`, `AWS::IAM::RolePolicy`.

   Some of these (routes, subnets, EIPs) probably shouldn't map to anything. Choosing which to add is a mapping decision, and it should go through the reviewed-label process in `tests/accuracy`.
4. **Minor:** on a Windows console the em dash in `--help` text shows as `�`.

## Not covered by this run

- A real pull request through the GitHub Action or the App receiver.
- An LLM-on scan that finishes. That's blocked on #38.
- Pilot users outside the project.
