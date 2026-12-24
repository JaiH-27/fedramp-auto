# FedRAMP-Auto

Automated FedRAMP 20x compliance engine. Point it at your Terraform, Azure ARM templates or AWS CDK app, get back a gap report and OSCAL package — no consulting firm required.

**Runs 100% locally.** Your infrastructure code never leaves your machine.

> **Not a compliance verdict.** The IDs this tool reports, such as `KSI-AC-1`, are its own control-based checks. They are not FedRAMP's published KSI IDs, and "KSI coverage" is the share of these checks that passed. Most official KSIs cover processes that infrastructure code cannot show. Use the results to prepare for an assessment, not to replace one. FedRAMP-Auto is not a 3PAO, does not grant or predict an authorization, and is not affiliated with or endorsed by FedRAMP or GSA.

---

## How it works

```
Your .tf files / ARM templates / cdk.out
     │
     ▼
Local CLI agent          ← strips secrets/PII before anything else runs
     │
     ▼
Mistral 7B (Ollama)      ← maps resources to NIST 800-53 controls
     │
     ▼
KSI gap detector         ← runs 29 (Low) / 33 (Moderate) control-based checks
     │
     ▼
Remediation advisor      ← plain-English fixes + snippets per gap (Terraform aws / azurerm, or CDK)
     │
     ▼
OSCAL SSP (JSON)         ← OSCAL 1.1.2 draft for review and completion
```

---

## 5-minute quickstart

### Prerequisites

- Python 3.11+
- [Poetry](https://python-poetry.org/docs/#installation)
- [Ollama](https://ollama.com) with Mistral 7B (see setup below)

### 1. Install Ollama + Mistral 7B

```bash
# macOS / Linux — run the setup script included in this repo
chmod +x scripts/setup_ollama.sh
./scripts/setup_ollama.sh
```

This installs Ollama, starts the local server, and pulls Mistral 7B (~4 GB).

### 2. Install FedRAMP-Auto

```bash
git clone https://github.com/JaiH-27/fedramp-auto
cd fedramp-auto
poetry install
```

### 3. Configure

```bash
cp .env.example .env
# Edit .env if you need non-default settings (baseline, output dir, etc.)
```

### 4. Run your first scan

```bash
poetry run fedramp-auto scan ./path/to/your/terraform --baseline low --output ./output
```

Output:

```
  FedRAMP-Auto · scan
    Directory : /your/infra
    Baseline  : LOW
    Model     : mistral
    Output    : ./output

  FedRAMP 20x LOW baseline gap report
    KSI coverage : 18/29 (62.1%)
    Critical gaps: 4
    High gaps    : 6
    Total gaps   : 14

  Results saved:
    ./output/scan_result.json
    ./output/report.md
    ./output/ssp.json
```

### 5. View the gap report

```bash
# Terminal summary
poetry run fedramp-auto report ./output/scan_result.json

# With remediation snippets (Terraform or CDK)
poetry run fedramp-auto report ./output/scan_result.json --remediations

# Full markdown report
open ./output/report.md

# Browse everything in a local web page
poetry run fedramp-auto dashboard ./output
```

### 6. Validate an OSCAL SSP

```bash
poetry run fedramp-auto validate ./output/ssp.json
```

The generated SSP is a draft containing inferred infrastructure evidence and
placeholder system details. Review and complete it with your system owner and
security team before using it in an authorization package. The local validator
checks OSCAL model structure and common FedRAMP fields; it does not replace the
official FedRAMP validation workflow.

---

## CLI reference

### `fedramp-auto scan`

```
fedramp-auto scan INFRA_DIR [OPTIONS]

Arguments:
  INFRA_DIR   Directory of .tf files, ARM templates and/or CDK cdk.out (searched recursively)

Options:
  --format    -f   auto | terraform | arm | cdk [default: auto]
  --baseline  -b   low | moderate            [default: low]
  --cloud     -c   auto | aws | azure | cdk  [default: auto]
  --output    -o   Output directory           [default: ./output]
  --model     -m   Ollama model name          [default: mistral]
  --ollama-url     Ollama API URL             [default: http://localhost:11434]
  --no-llm         Static rules only, no LLM
  --verbose   -v   Debug logging
  --webhook        POST a scan summary to this URL      [env: FEDRAMP_WEBHOOK_URL]
  --webhook-secret Sign it with HMAC-SHA256             [env: FEDRAMP_WEBHOOK_SECRET]
```

Exit codes: `0` = no critical gaps, `2` = critical gaps found (useful in CI).

### Azure ARM templates

With `--format auto` (the default) every `*.json` file whose `$schema` is an ARM
`deploymentTemplate` is scanned alongside any `.tf` files; other JSON (and
`*.parameters.json`) is skipped. Nested child resources are expanded to their
full type (e.g. `Microsoft.Storage/storageAccounts/blobServices`), symbolic-name
templates (`languageVersion: 2.0`, as emitted by Bicep) are supported, and simple
`[parameters('x')]` / `[variables('x')]` references are resolved from defaults so
the static rules see real settings. `secureString` parameters are never resolved.

To scan Bicep, compile first: `az bicep build --file main.bicep`.

### AWS CDK / CloudFormation

CDK apps are scanned through what they synthesize, which is exactly what gets
deployed. Run `cdk synth` first, then point the scanner at the project (or
straight at `cdk.out`):

```bash
cdk synth
poetry run fedramp-auto scan . --format cdk
```

Any `*.json`, `*.yaml` or `*.yml` file with a `Resources` map of `AWS::*` types is
parsed, so hand-written CloudFormation works too, in JSON or YAML. YAML short-form
intrinsics (`!Ref`, `!Sub`, `!GetAtt`, ...) are read as their long form, and YAML
resources get source lines like JSON ones. A YAML template that can't be parsed is
reported as a parse warning, and the scan warns that coverage is partial and records
the count as `skipped_yaml_templates` in `scan_result.json`. CDK's own `manifest.json`, `tree.json`,
`*.assets.json` and bundled asset files are skipped, as are `AWS::CDK::Metadata`
resources. Resources are named by their CDK construct path
(`AuditStack/AuditBucket`) rather than the hashed logical ID, and
`{"Ref": "Param"}` is resolved from the parameter's `Default` (never for
`NoEcho` parameters).

Each resource in `scan_result.json` records where it was found: `source_file`
and `source_line` (the line of a Terraform block, an ARM resource, or a
CloudFormation logical ID; `null` if unknown). For CDK that line is in the
synthesized template under `cdk.out`, not in your construct code. Use the
construct path to find the source.

Gaps get AWS CDK (TypeScript) remediation snippets automatically — see below.

### Remediation snippets: Terraform (AWS / Azure) or AWS CDK

| `--cloud` | Snippets |
|-----------|----------|
| `aws`     | Terraform, `aws` provider |
| `azure`   | Terraform, `azurerm` provider |
| `cdk`     | AWS CDK v2, TypeScript (`aws-cdk-lib`) |

With `--cloud auto` (the default) the target is picked from the scanned
resources: Azure if `azurerm_*` / `Microsoft.*` resources outnumber all AWS
ones; otherwise `cdk` if CloudFormation `AWS::*` types outnumber Terraform
`aws_*` types, else `aws`. Force a target with `--cloud`; for example,
`--cloud aws` gives Terraform fixes for hand-written CloudFormation.

Static `azurerm` snippets cover the same KSIs as the AWS library — data at rest
(Key Vault CMK, storage infrastructure encryption, SQL TDE, disk encryption sets),
TLS 1.2+ in transit, Activity Log → Log Analytics, VNet/NSG boundaries, Defender
for Cloud scanning, Sentinel monitoring and Recovery Services backups. Other gaps
fall back to the LLM, which is prompted for the selected provider. The chosen
cloud is recorded in `scan_result.json` (`cloud`, and per remediation).

Static CDK snippets cover the same seven KSIs: a rotating CMK with SSE-KMS
buckets and encrypted RDS, HTTPS listeners with the TLS 1.3/1.2 policy, a
multi-region CloudTrail, a tiered VPC with flow logs, Inspector v2 + Security
Hub (NIST 800-53 Rev. 5) + ECR scan-on-push, GuardDuty alerting, and AWS
Backup. Each snippet is imports plus code for a Stack constructor. Each
remediation in `scan_result.json` has a `snippet_language` (`hcl` or
`typescript`); the snippet itself stays under the `terraform_snippet` key for
compatibility.

Every CDK snippet is type-checked (`tsc --strict`), synthesized, and re-scanned
to confirm it closes its KSI:

```bash
poetry run python scripts/check_cdk_snippets.py      # needs Node.js 18+
FEDRAMP_CHECK_CDK=1 poetry run pytest tests/test_check_cdk_snippets.py
```

### `fedramp-auto report`

```
fedramp-auto report RESULT_FILE [OPTIONS]

Options:
  --remediations  -r   Print remediation snippets (Terraform or CDK)
```

### `fedramp-auto notify` and webhooks

```
fedramp-auto notify RESULT_FILE [OPTIONS]

Options:
  --webhook         URL to POST to                       [env: FEDRAMP_WEBHOOK_URL]
  --webhook-secret  HMAC-SHA256 signing secret           [env: FEDRAMP_WEBHOOK_SECRET]
  --previous        Scan to compare against [default: newest earlier scan in history/]
```

`scan --webhook URL` (or `FEDRAMP_WEBHOOK_URL`) sends the same summary after
every scan; `notify` sends one for a result you already have. The payload lists
**new**, **resolved** and **open** gaps since the previous scan of the same
directory and baseline, with remediation advice for each open gap. With a
secret, `"<timestamp>.<body>"` is signed as `X-FedRAMP-Auto-Signature: sha256=<hex>`,
with the time in `X-FedRAMP-Auto-Timestamp`, so receivers can reject replays
older than 5 minutes. `X-FedRAMP-Auto-Delivery` is a per-send id that stays the
same across retries.

Resource names, file paths and infrastructure code are not sent. A failed
webhook is reported as a warning and never changes `scan`'s exit code
(`notify` exits 1).

### `fedramp-auto serve-app`: self-hosted GitHub App

> **Experimental**, not part of the supported v0.1.0 workflow. Full setup,
> tunnelling and data-flow details: [docs/github-app.md](docs/github-app.md).

One install covers every repository in an organisation, and reviewers see
**notice** annotations on the resources a pull request changed ("maps to
AU-9, SC-28"). The check run's conclusion is always *neutral*: it reports
evidence mappings, never pass or fail. Gaps stay in the summary.

The receiver runs on your own machine. Each pull request's head commit is
checked out into a temp folder, scanned locally and deleted afterwards.

1. Create a GitHub App with permissions **Checks: write**, **Contents: read**
   and **Pull requests: read**. Subscribe it to **Pull request** events and set
   a webhook secret. Download its private key, then install the App on your
   repositories.
2. Run the receiver. Secrets come from the environment only:

   ```bash
   pip install "fedramp-auto[github-app]"
   export FEDRAMP_APP_ID=123456
   export FEDRAMP_APP_PRIVATE_KEY_FILE=/secure/path/app.private-key.pem
   export FEDRAMP_APP_WEBHOOK_SECRET=...   # the App's webhook secret
   fedramp-auto serve-app                   # listens on 127.0.0.1:8787
   ```

3. Point the App's webhook URL at the receiver through your own HTTPS reverse
   proxy or tunnel. `GET /` is a health check.

Deliveries with a missing or wrong `X-Hub-Signature-256` are rejected before
the payload is parsed (the raw body is read only to check the signature), and
repeat deliveries are ignored. `--llm` allows the local
Ollama fallback during scans; it is off by default.

### `fedramp-auto dashboard`

```
fedramp-auto dashboard [RESULTS] [OPTIONS]

Arguments:
  RESULTS              Folder of scan results, or one scan_result.json [default: ./output]

Options:
  --port    -p  INT    Local port to serve on, 0 picks a free one  [default: 8765]
  --export  -e  FILE   Write a standalone HTML file instead of serving
  --no-open            Do not open a browser
```

The dashboard is for the people who review results rather than run scans:

- **Overview:** KSI coverage, open gaps by severity, baseline and cloud.
- **KSIs:** every KSI in the baseline. Expand one to see the resources and rationale behind each control.
- **Official KSIs:** FedRAMP's published list, showing which mapped controls this scan saw. This is evidence, not a pass or fail.
- **Remediation:** fix guidance and snippets for each gap, most severe first.
- **History:** coverage over time. Every scan keeps a timestamped copy in `output/history/`.
- **Print report:** all of the above as one printable document.

`RESULTS` is searched recursively, so one folder can hold several projects. Scans are grouped by scanned directory and baseline.

It stays local. The server only listens on `127.0.0.1`, and the page has no external dependencies: a Content-Security-Policy blocks every network request. `--export` gives you a single file to share. Source paths in it are trimmed to the part that differs between files, but it does contain your resource names and findings.

### `fedramp-auto validate`

```
fedramp-auto validate SSP_FILE [OPTIONS]

Options:
  --verbose  -v   Debug logging
```

---

## CI/CD integration

### GitHub Action: compliance check on every pull request

The repository is a GitHub Action. On a pull request it scans the PR and its
base branch, then posts **one comment that updates on every push**. The
comment shows KSI coverage and its change, new and resolved gaps, and fixes
for the new gaps. The check fails only when the PR *introduces* a critical
gap, so existing gaps don't block unrelated work.

```yaml
# .github/workflows/fedramp.yml
name: FedRAMP compliance
on: pull_request

permissions:
  contents: read
  pull-requests: write   # to post the comment

jobs:
  fedramp:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # CDK apps: synthesize first, then scan cdk.out
      # - run: npm ci && npx cdk synth
      - uses: JaiH-27/fedramp-auto@main   # pin to a commit SHA for production
        with:
          path: infra
          baseline: moderate
```

| Input | Default | Description |
|-------|---------|-------------|
| `path` | `.` | Directory to scan |
| `format` | `auto` | `auto` \| `terraform` \| `arm` \| `cdk` |
| `baseline` | `low` | `low` \| `moderate` |
| `cloud` | `auto` | Fix snippets: `auto` \| `aws` \| `azure` \| `cdk` |
| `fail-on` | `new-critical` | `new-critical` \| `any-critical` \| `never` |
| `comment` | `true` | Post / update the PR comment |
| `comment-id` | the path | Keeps several comments apart (e.g. one job per stack) |
| `upload-artifact` | `true` | Upload `scan_result.json`, `report.md`, `ssp.json` and `comment.md` |

Outputs: `coverage`, `coverage-delta`, `new-gaps`, `new-critical-gaps`,
`resolved-gaps`, `failed`. The comment is also written to the job summary.

**Privacy:** the action runs on your own runner with static rules only
(`--no-llm`). Infrastructure code isn't sent anywhere. It calls the GitHub API
to post the PR comment and, unless `upload-artifact` is `"false"`, to upload
the scan results as a workflow artifact (see the privacy model below). Pull requests from forks get a read-only
token, so the comment is skipped with a warning, and the job summary still has
the report.

This repository runs the action on its own `tests/fixtures` for every PR
(`.github/workflows/fedramp-scan.yml`).

### Any other CI

```bash
fedramp-auto scan ./infra --no-llm -o head          # exit 2 = critical gaps
fedramp-auto pr-comment head/scan_result.json --base base/scan_result.json \
    -o comment.md --fail-on new-critical            # exit 2 = policy failed
```

---

## Architecture

| Module | Purpose |
|--------|---------|
| `fedramp_auto.parser.terraform` | Parses .tf files via `python-hcl2`, strips secrets |
| `fedramp_auto.parser.arm` | Parses Azure ARM JSON templates into the same model |
| `fedramp_auto.parser.cloudformation` | Parses CloudFormation / CDK-synthesized templates into the same model |
| `fedramp_auto.mapper.control_mapper` | Static rules + Mistral 7B → NIST 800-53 controls |
| `fedramp_auto.gaps.detector` | Gap analysis: 29 Low / 33 Moderate control-based checks |
| `fedramp_auto.advisor.remediation` | Per-gap fix guidance + snippets (Terraform `aws` / `azurerm`, AWS CDK) |
| `fedramp_auto.oscal` | OSCAL SSP generation via `compliance-trestle` |
| `fedramp_auto.ci` | PR scan diff, PR comment rendering and posting (GitHub Action) |
| `fedramp_auto.dashboard` | Local web dashboard: one self-contained page, served on loopback or exported |
| `fedramp_auto.integrations.webhook` | Signed scan-summary webhook (new / resolved / open gaps) |
| `fedramp_auto.cli.main` | Typer CLI (scan / report / pr-comment / notify / dashboard / validate) |

---

## Privacy model

- Raw `.tf` / ARM / CloudFormation files **never leave your machine**.
- The parser strips string values matching secret patterns before any processing.
- Mistral 7B runs locally via Ollama — no data sent to any cloud API.
- Only sanitized resource *type* and *attribute name* data is passed to the model.
- `scan` sends nothing anywhere. Three features send data only when you set them up:
  - `--webhook` sends a JSON payload to your endpoint (signed if you set a
    secret). Its fields are:
    - `event`, `schema_version`, `generated_at`, `target` (the scanned
      directory's name only), `baseline` and `cloud`;
    - `coverage`: `pct`, `previous_pct`, `delta`, `satisfied_ksis`,
      `total_ksis`;
    - `summary`: `open_gaps`, `critical_gaps`, `new_gaps`,
      `new_critical_gaps`, `resolved_gaps`, `has_previous`;
    - `new_gaps`, `resolved_gaps` and `open_gaps`: lists of gaps, each with
      `ksi_id`, `title`, `severity` and `missing_controls`. Gaps in `new_gaps`
      and `open_gaps` also have `remediation`, which is `null` when the scan
      has no remediation for that KSI, and otherwise holds
      `risk_explanation`, `remediation_action`, `terraform_snippet`,
      `snippet_language`, `cloud` and `source` (`static`, `llm` or
      `generic`);
    - `ci`, only when `GITHUB_REPOSITORY` is set (as in GitHub Actions):
      `repository`, `ref`, `sha` and `url` (the workflow run URL).

    It never holds resource names, source file paths or your infrastructure
    code. Fix snippets are FedRAMP-Auto's templates, or text from the local
    model with `--llm`, not copies of your code.
  - The GitHub Action posts its PR comment to the GitHub API. By default
    (`upload-artifact: "true"`) it also uploads `scan_result.json`, `report.md`,
    `ssp.json` and `comment.md` as a workflow artifact. Those files hold more
    than the comment: `scan_result.json` lists every resource with its file
    path, line range, mapped controls and rationales, and `ssp.json` names the
    resource behind each control. Anyone who can download the repository's
    workflow artifacts can read them. Set `upload-artifact: "false"` to skip
    the upload.
  - The self-hosted GitHub App (`serve-app`, experimental) runs on your machine.
    For each pull request it makes authenticated read requests to GitHub with
    an installation token: it reads the pull request diff through the API and
    fetches the head commit with git. It scans that checkout locally and
    deletes it afterwards. The only thing it publishes back to GitHub is a
    check run: its metadata (name, head commit, neutral conclusion, a link to
    the pull request), a summary (KSI coverage and the IDs of KSIs with gaps)
    and notice annotations with file paths, line ranges, resource names,
    control IDs and rationales. No source code or snippets are uploaded. Annotations are visible to anyone who
    can see the pull request. See [docs/github-app.md](docs/github-app.md#4-what-is-sent-where).

---

## Roadmap

- [x] Phase 1: Terraform parser + project scaffold
- [x] Phase 2: Control mapper + KSI gap detector + remediation advisor
- [x] Phase 3: OSCAL SSP generator (compliance-trestle integration)
- [x] Phase 4: CLI (scan / report / validate)
- [x] Azure ARM template support
- [x] Azure (`azurerm`) remediation snippets
- [x] AWS CDK support (via `cdk synth` → CloudFormation)
- [x] AWS CDK remediation snippets
- [x] GitHub Action for automated PR comments
- [ ] GitHub App (org-wide install, Checks API annotations): experimental `serve-app` since 0.1.0; supported status planned for v0.2
- [x] Web dashboard
- [x] Signed scan-summary webhooks

---

## License

MIT, see [LICENSE](LICENSE). Provided as is, without warranty.
