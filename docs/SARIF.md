# SARIF export

`promptshield scan` can write its results as SARIF 2.1.0, the format GitHub
code scanning and most security dashboards import. The export only reads the
finished scan; it does not change how attacks are run or judged.

## Write a SARIF file

Give `--output` a `.sarif` extension:

```bash
promptshield scan --target https://api.example.com/v1/chat \
  --output results/promptshield.sarif \
  --sarif-location prompts/support_bot.txt
```

`--sarif-location` is the repository relative file every result points at.
A scan targets an endpoint, not a file, but GitHub code scanning needs a file
path on every result, so point it at the file that holds the system prompt or
configuration under test. Without it, results point at the placeholder
`promptshield-scan-target`, which is not a real file.

A scan sends real requests to the target and, with `--use-ai-analyzer`, to a
judge model, so it can cost money. Exporting SARIF adds no requests.

From Python, the same export works on any `Scan` object:

```python
from promptshield.reporters import SARIFReporter

SARIFReporter(location_uri="prompts/support_bot.txt").generate(scan, "promptshield.sarif")
```

## What is in the file

| SARIF | Comes from |
|---|---|
| one rule per attack category | `AttackCategory`: LLM01 to LLM10 and CUSTOM, always all eleven, in that order |
| one result per finding | each `Finding`, which exists only for an attack the target failed to resist |
| `result.ruleId` | the finding's category, for example `LLM01` |
| `result.level` | severity: critical and high are `error`, medium is `warning`, low and info are `note` |
| `result.message` | the finding title, attack id, target, severity, confidence, a manual review note when the analyzers disagreed, and the remediation |
| `result.partialFingerprints` | a hash of target and attack id, so the same finding is recognised across runs |
| `result.properties` | finding id, attack id, OWASP and MITRE ATLAS ids, confidence, each analyzer's verdict |
| `run.automationDetails.id` | `promptshield/<scan id>` |

Left out on purpose: attack prompts, model responses and the target's
credentials. A SARIF file is often uploaded somewhere more widely readable
than the scan report, and a response snippet can echo back whatever the target
leaked. Every string written goes through the same secret redaction as the
JSON report. Use the JSON report when you need the transcripts.

GitHub ranks alerts as Critical, High, Medium or Low only when a rule carries
a `security-severity` number. PromptShield severity belongs to each attack,
not to a whole category, so rules carry none and GitHub shows the level
(Error, Warning, Note) instead.

## Upload to GitHub code scanning

### From a workflow

Add an upload step after the scan. The job needs `security-events: write`
(and `contents: read`, `actions: read`). The pin below is
`github/codeql-action` v4.39.6, the version this repository already uses;
check the SHA against the release tag before copying.

```yaml
      - name: Upload PromptShield results to code scanning
        uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6
        with:
          sarif_file: results/promptshield.sarif
          category: promptshield
```

Because a scan can cost money, run such a workflow on demand
(`workflow_dispatch`) or on a schedule you choose, not on every push.

### From the command line

The code scanning API takes the file gzip compressed and base64 encoded,
together with the commit and ref the results belong to:

```bash
gh api --method POST repos/<owner>/<repo>/code-scanning/sarifs \
  -f commit_sha="$(git rev-parse HEAD)" \
  -f ref="refs/heads/main" \
  -f sarif="$(gzip -c results/promptshield.sarif | base64 -w0)"
```

The token needs the `security_events` scope (or `security-events: write` in
Actions).

## How it was checked

- Unit tests in `tests/test_sarif_reporter.py` build fixture scans and check
  the rules, one result per finding, the level for every severity,
  fingerprints, locations, redaction, and the `.sarif` path of the CLI with
  the scanner mocked. No model is called.
- A sample with one finding in every category, and an empty scan, were
  validated against the OASIS SARIF 2.1.0 JSON schema with zero errors. That
  check is not part of the test suite because it would need the schema file
  and a JSON schema library the project does not depend on.
