# Self-hosted GitHub App setup

> **Experimental.** The GitHub App receiver (`fedramp-auto serve-app`) is not
> part of the supported v0.1.0 workflow. Use the [GitHub Action](../README.md#github-action-compliance-check-on-every-pull-request)
> for a supported pull request check.

The receiver lets one GitHub App installation cover every repository in an
organisation. For each pull request it adds a check run called
**FedRAMP-Auto control mapping**. The check carries **notice** annotations on the
resources the pull request changed (for example "maps to AU-9, SC-28"), and
coverage and gaps go in the check summary. The conclusion is always
**neutral**: it reports evidence mappings, not pass or fail, and it is not a
compliance determination.

The receiver runs on a machine you control. GitHub never runs FedRAMP-Auto and
never receives your infrastructure code.

## 1. Register the GitHub App

In GitHub, go to **Settings → Developer settings → GitHub Apps → New GitHub App**.
For an organisation, use the organisation's settings instead.

| Setting | Value |
|---|---|
| Webhook | Active |
| Webhook URL | The public HTTPS URL of your tunnel or proxy (see step 3). You can fill it in later. |
| Webhook secret | A long random string, e.g. `python -c "import secrets; print(secrets.token_hex(32))"`. Keep it for step 2. |
| Repository permissions | **Checks: Read and write**, **Contents: Read-only**, **Pull requests: Read-only**. Leave everything else at *No access*. (Metadata: read-only is added automatically.) |
| Subscribe to events | **Pull request** |
| Where can this App be installed? | *Only on this account* unless you mean to share it |

After creating the App:

1. Note the **App ID** on its settings page.
2. Under **Private keys**, choose **Generate a private key**. Store the `.pem`
   file somewhere only the receiver's user can read, e.g. `chmod 600`.
   Anyone with this key can act as the App.
3. Choose **Install App** and pick the repositories it should cover.

The receiver acts on `pull_request` deliveries with the actions `opened`,
`synchronize` and `reopened`. It acknowledges other actions and events and
ignores them (a `ping` gets `200`).

## 2. Run the receiver

Install the optional App dependencies and pass the three secrets through the
environment. They are never accepted as command-line flags, so they stay out
of shell history and process listings.

```bash
pip install "fedramp-auto[github-app]"

export FEDRAMP_APP_ID=123456
export FEDRAMP_APP_PRIVATE_KEY_FILE=/secure/path/app.private-key.pem
export FEDRAMP_APP_WEBHOOK_SECRET=...     # the secret from step 1

fedramp-auto serve-app                    # listens on 127.0.0.1:8787
```

PowerShell:

```powershell
$env:FEDRAMP_APP_ID = "123456"
$env:FEDRAMP_APP_PRIVATE_KEY_FILE = "C:\secure\app.private-key.pem"
$env:FEDRAMP_APP_WEBHOOK_SECRET = "..."
fedramp-auto serve-app
```

| Option | Default | Meaning |
|---|---|---|
| `--host` | `127.0.0.1` | Interface to listen on. Keep loopback and put a proxy or tunnel in front. |
| `--port`, `-p` | `8787` | Port to listen on. |
| `--llm` | off | Allow the local Ollama fallback for resources without static rules. Scans are slower; see the README's privacy model. |

The machine also needs `git` on the `PATH`. For each job the receiver:

1. receives the delivery, answers GitHub at once and queues the job for a
   single worker thread;
2. mints a short-lived installation token for that job only;
3. fetches the pull request's head commit (depth 1) into a new temporary
   directory. The token reaches git through environment configuration, never
   the command line, the remote URL or `.git/config`;
4. runs a normal `fedramp-auto scan` on it. The scan parses files and never
   executes the pull request's code;
5. reads the pull request diff, builds annotations for the changed resources
   and publishes the check run;
6. deletes the temporary directory, whether or not the job succeeded.

## 3. Expose the receiver to GitHub

GitHub must reach the receiver over HTTPS. FedRAMP-Auto doesn't include or
recommend a hosted relay. Use your own reverse proxy or tunnel and forward to
`http://127.0.0.1:8787/`, for example:

- a reverse proxy (nginx, Caddy, IIS) on a host with a TLS certificate;
- a tunnel you already operate, such as Cloudflare Tunnel or Tailscale Funnel.

Set the App's **Webhook URL** to the public HTTPS address. `GET /` answers with
a health check, so you can test the proxy first. Then use **Advanced → Recent
Deliveries → Redeliver** on the App's settings page to send a test delivery.

The receiver rejects:

- bodies larger than 25 MiB (`413`);
- deliveries with a missing or wrong `X-Hub-Signature-256`, before the payload
  is parsed. The raw body is read only to check the signature.

It ignores repeat deliveries with the same `X-GitHub-Delivery` id.

## 4. What is sent where

| Destination | What it receives |
|---|---|
| GitHub Checks API | Check run name, head commit, neutral conclusion, a summary (KSI coverage and the IDs of KSIs with gaps), a link to the pull request, and notice annotations, sent in batches of 50. Each annotation has the file path, line range, resource name, control IDs and rationale. |
| GitHub API (read) | Requests for the pull request diff and the head commit, using the installation token. |
| Your machine | The checked-out commit, deleted after the scan. Logs hold only the delivery id, repository, pull request number and outcome, never scanner output or file contents. |
| Ollama (only with `--llm`) | Sanitised resource types and attribute names, on your local Ollama endpoint. |

Source files and code snippets aren't uploaded anywhere. Annotations do reveal
resource names, paths and how they map to controls. Install the App only on
repositories where that is acceptable to everyone who can see pull requests.

## Troubleshooting

- **`Set FEDRAMP_APP_... in the environment`**: one of the three variables is
  missing in the shell that runs `serve-app`.
- **`GitHub App auth needs PyJWT`**: install the extra:
  `pip install "fedramp-auto[github-app]"`.
- **Deliveries show `401` in GitHub**: the webhook secret in the App settings
  and `FEDRAMP_APP_WEBHOOK_SECRET` differ.
- **No check appears**: check the receiver log for the delivery id. Confirm the
  App is installed on that repository with the three permissions above. After
  changing permissions, accept the new permissions on the installation.
