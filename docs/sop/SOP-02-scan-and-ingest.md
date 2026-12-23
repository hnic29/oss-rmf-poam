# SOP-02: Scan and ingest findings

**Purpose:** turn scanner findings into POAMs.
**Who:** security engineer or ISSO. **When:** on demand, or on a schedule (SOP-03).

## Rules that keep the POAM correct

1. **One scope name per scan target, and never change it.** The scope (`--scope prod-infra`) is part of each POAM's identity. A new name creates a second set of POAMs.
2. **Run the scan from the same folder with the same target path each time.** Checkov and Trivy report file paths relative to where they ran. A different path looks like a different resource.
3. **Each ingest must be a complete scan of its scope.** Anything open in that scope that is missing from the file is closed as remediated. For a partial scan add `--no-auto-close`.
4. A failed scan must not be ingested. The tool refuses files that are not valid SARIF or Prowler output, and `scan` stops when Checkov writes no result.

## A. Infrastructure as code with Checkov (built in)

Covers Terraform, CloudFormation, Kubernetes manifests, Helm, Dockerfiles, ARM and Bicep.

```powershell
.venv\Scripts\python -m poam scan C:\src\my-infra --scope my-infra
```

**Expected output:** `checkov scan of my-infra: N findings -> N created, 0 unchanged, 0 reopened, 0 auto-closed`, and an `alert:` line if any new item is CRITICAL or HIGH.

## B. Live cloud account with Prowler

Prowler is the closest open-source equivalent to Security Hub's NIST standard. It carries its own NIST 800-53 Rev 5 mapping, which this tool uses unchanged.

```bash
pip install prowler
prowler aws --output-formats json-ocsf --output-directory prowler-out
```

```powershell
.venv\Scripts\python -m poam ingest prowler-out\<file>.ocsf.json --scope aws-<account-id>
```

Prowler needs read-only credentials (the AWS managed policies `SecurityAudit` and `ViewOnlyAccess`). Use `prowler azure`, `prowler gcp` or `prowler kubernetes` for other platforms. Passed checks and muted findings are skipped.

## C. Containers, hosts and IaC with Trivy

For a folder of infrastructure code, the tool runs Trivy for you:

```powershell
.venv\Scripts\python -m poam scan C:\src\my-infra --scope my-infra-trivy --scanner trivy
```

It picks the first of these that is available and prints which one it used (`trivy ran via ...`):

| Order | Runner | When |
|---|---|---|
| 1 | Native | `trivy` is on the PATH |
| 2 | Docker | The `docker` command exists and its daemon answers |
| 3 | WSL | Windows with WSL installed, and neither of the above |

**The WSL runner.** On first use it creates a separate WSL distribution named `poam-scanner` in `%USERPROFILE%\.poam-scanner`: Alpine Linux 3.21.3 with Trivy 0.77.0, about 60 MB downloaded. Both downloads are checked against SHA-256 values pinned in `poam/trivy.py`, and nothing is installed if either differs. Your other WSL distributions are not touched. Later scans reuse it and take about a second. To remove it:

```powershell
wsl --unregister poam-scanner
```

If WSL itself is missing, the tool stops and tells you to run `wsl --install` (needs administrator rights and a restart, so it does not do that for you). Only folders on a local drive can be scanned through WSL.

File paths in the results are relative to the scanned folder for all three runners, so switching runner does not create duplicate POAMs. Checkov and Trivy are different sources: give them different scope names or expect one POAM per scanner for the same weakness.

For images or host file systems, run Trivy yourself and ingest the file:

```bash
trivy config --format sarif --output trivy.sarif ./infra
trivy image  --format sarif --output image.sarif nginx:1.27
trivy fs --scanners vuln,misconfig --format sarif --output fs.sarif .
```

```powershell
.venv\Scripts\python -m poam ingest trivy.sarif --scope my-infra-trivy
```

## D. Any other tool that writes SARIF

Semgrep, KICS, Grype, Bandit, CodeQL and others all work with `ingest`. The source name is taken from the SARIF file.

## After every ingest

1. List what is open.

   ```powershell
   .venv\Scripts\python -m poam list --status OPEN
   ```

2. Look for `UNMAPPED` in the controls column, and for `mapping: keyword` in the dashboard. Those need a person to confirm the control. Add the rule to `mappings/controls.json` under `rules` so it is exact next time:

   ```json
   "CKV_AWS_999": {"controls": ["SC-7"], "severity": "HIGH"}
   ```

   The mapping applies to new POAMs. Existing ones keep the control they were created with.

## Severity and due dates

| Risk | Days to remediate | Override with environment variable |
|---|---|---|
| CRITICAL | 15 | `POAM_SLA_CRITICAL` |
| HIGH | 30 | `POAM_SLA_HIGH` |
| MEDIUM | 90 | `POAM_SLA_MEDIUM` |
| LOW | 180 | `POAM_SLA_LOW` |

Severity comes from the scanner when it supplies one (Prowler, Trivy). Open-source Checkov does not supply severity, so it comes from `mappings/controls.json`. A Checkov rule that is not in that file defaults to HIGH.

## Verification status of this SOP

Section A was run on this repository's samples on Windows and in GitHub Actions. Section C: the WSL runner was run on Windows 11 (distro created from scratch, then reused), and the Docker runner runs in the GitHub Actions workflow. The native runner and the manual `trivy image` / `trivy fs` commands were not run. Section B was tested against a sample file built to Prowler's documented output layout, not against a live cloud account. Run it once against a non-production account before relying on it.
