# exposure-scanner

A Python command-line scanner for authorized exposure assessments. It reads a list of hosts, URLs or S3 bucket names, runs selected checks against each target, scores the findings and writes evidence-backed report packages for the system owner.

The project started as an Elasticsearch-only scanner called `Elastic-search-filter`; links to the old name redirect here. It now has a module interface, and Elasticsearch is one of four modules.

## Authorized use only

Run this tool only against systems you own or have written permission to test.

What it does on the network:

- `elasticsearch`, `laravel_debug` and `s3_bucket_impact` send unauthenticated `GET` and `HEAD` requests only. They do not write, change or delete data and do not exploit anything.
- TLS certificate verification is disabled for these requests, because exposed services often use self-signed certificates.
- `trufflehog_s3` runs the TruffleHog CLI with the AWS credentials available in the environment, if any. TruffleHog verifies the credentials it finds by calling the provider's API. This module leaves that verification on.

What ends up in the output files:

| Module | Stored | Not stored |
|---|---|---|
| `elasticsearch` | Rule names and matched keywords (for example `pii: email, first_name`); cluster name, version, index count | Document contents |
| `laravel_debug` | Which `.env` secrets leaked, as rule names (for example `app_key`, `db_password`); security contacts from `security.txt` or the home page | Variable values |
| `s3_bucket_impact` | Matching object keys (up to ten per rule); keys and status codes of up to 25 `HEAD` checks | Object contents (never downloaded) |
| `trufflehog_s3` | Detector, object key, verification status, redacted preview, 16-character SHA-256 fingerprint | The raw secret |

The output still describes weaknesses in someone else's systems, so share it only with the owner. The `.gitignore` covers the default output names. A safer habit is to run scans from a working directory outside the repository (see [Usage](#usage)).

The legacy `es_deep_inspector.py` counts the e-mail addresses and phone numbers it finds in sampled documents. Its `deep_analysis_<host>_<port>.json` keeps the counts and up to five masked examples per index (for example `j***@example.com` and `+*********34`); the `.txt` next to it shows only the counts. Treat both files like the other outputs.

## Modules

| Module | What it checks | Requests |
|---|---|---|
| `elasticsearch` | Unauthenticated Elasticsearch: cluster identity, index list, and a document sample matched against 14 keyword rules (credentials, passwords, PII, financial, medical, ransomware notes and others) | `GET /`, `/_cat/indices`, `/_search?size=N` (N ≤ 100), `/_cluster/health`, `/_cluster/state`. If the target has no port: ports 9200, 9300, 9201, 9202, 5601, 8080, 443 and 80, over HTTP and then HTTPS |
| `laravel_debug` | Laravel debug pages (Whoops, Ignition, stack traces) and leaked `.env` variable names. After a detection it also looks for a security contact | `GET /` and a non-existent path that triggers the error page. After a detection, `/.well-known/security.txt` and `/security.txt` too |
| `s3_bucket_impact` | Anonymous S3 access: bucket existence and region, public listing, publicly readable objects, sensitive object names (secrets, private keys, database dumps, logs, PII-like names, source and config files) | `HEAD` on the bucket, one `ListObjectsV2` request (`max-keys` = `--sample-size`, up to 1000), `HEAD` on up to 25 listed objects |
| `trufflehog_s3` | Secrets inside objects of the supplied S3 buckets | `trufflehog s3 --bucket=<name> --json --no-update` |

## Requirements

- Python 3.10 or newer. CI runs 3.10 and 3.14.
- `requests`, and `Pillow` for the evidence images.
- Optional: the [TruffleHog](https://github.com/trufflesecurity/trufflehog) CLI, for `trufflehog_s3`.
- Optional: Firefox or Chromium. It is only used if Pillow cannot draw an evidence image.

## Installation

```bash
git clone https://github.com/Ximer8/exposure-scanner.git
cd exposure-scanner
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

`trufflehog_s3` looks for the binary in this order:

1. `--trufflehog-path` or the `TRUFFLEHOG_PATH` environment variable;
2. `PATH`;
3. the usual Go install locations;
4. a prompt for the path, if the terminal is interactive.

If it still finds nothing, it prints a warning and skips its checks.

## Usage

```bash
python3 scanner.py --list-modules
python3 scanner.py -i targets.txt                       # elasticsearch only (default)
python3 scanner.py -i targets.txt --modules laravel_debug
python3 scanner.py -i targets.txt --modules elasticsearch,laravel_debug
python3 scanner.py -i targets.txt --modules all
```

Outputs go to the current directory, so it is cleaner to run from a separate working directory:

```bash
mkdir -p ~/scans/lab-01 && cd ~/scans/lab-01
python3 /path/to/exposure-scanner/scanner.py -i targets.txt --modules all
```

The input is either a CSV export (set `--delimiter` if it is not a comma) or a plain list with one target per line:

```text
http://192.0.2.10:9200
198.51.100.7:9200
https://app.example.com
your-bucket-name
s3://your-bucket-name
https://your-bucket-name.s3.eu-central-1.amazonaws.com
```

Duplicate targets are removed. Each module decides which targets it can handle; for example, the S3 modules ignore IP addresses.

| Option | Default | Meaning |
|---|---|---|
| `-i`, `--input` | | Target file |
| `--modules` | `elasticsearch` | Comma-separated module names, or `all` |
| `--list-modules` | | Print the available modules and exit |
| `--delimiter` | `,` | CSV delimiter |
| `-w`, `--workers` | `30` | Worker threads |
| `-t`, `--timeout` | `10` | Request timeout, seconds |
| `--sample-size` | `500` | Sample size: documents per `_search` (capped at 100) and S3 keys per listing (capped at 1000) |
| `--skip-ip-targets` | off | Drop targets whose host is an IP address |
| `--force-scan` | off | Ignore cached results and scan again |
| `--trufflehog-path` | | Path to the TruffleHog binary |
| `--out-results`, `--out-critical`, `--out-json`, `--out-module-dir`, `--out-report-dir` | see below | Output locations |

## Local demo

`demo/fake_es.py` is a fake Elasticsearch node for trying the scanner without touching a real system. It uses only the standard library, listens on `127.0.0.1` only, and serves two indices of made-up data:

- `customers`: names, `example.com` and `example.org` addresses, `555` phone numbers and a placeholder password hash;
- `app-logs`: two log lines.

With the virtual environment from [Installation](#installation) active:

```bash
# terminal 1, from the repository root
python3 demo/fake_es.py                # http://127.0.0.1:9200; use --port to change it

# terminal 2, from the repository root
REPO="$PWD"
mkdir -p /tmp/exposure-demo && cd /tmp/exposure-demo
printf '127.0.0.1:9200\n' > targets.txt
python3 "$REPO/scanner.py" -i targets.txt --force-scan
python3 "$REPO/es_deep_inspector.py" http 127.0.0.1 9200
```

What to expect:

- `scanner.py` reports one `high` finding for `http://127.0.0.1:9200`. Its rules are `passwords`, `pii`, `medical`, `support_chats` and `production`, and its report package is in `critical_reports/high/elasticsearch_127.0.0.1_9200/`.
- `medical` and `support_chats` are false positives. The rules match keywords as substrings, and the log index contains the word `health` and a `message` field. The `Matched:` line in `module_summaries/elasticsearch_summary.txt` shows the keyword behind each rule. That line is what you check before reporting a finding.
- The scanner's output files contain no document values.
- `es_deep_inspector.py` marks `customers` as critical, gives `app-logs` a score of 0, and keeps only masked samples such as `a***@example.com`.
- Terminal 1 logs every request. The first five come from the `elasticsearch` module and match the [Modules](#modules) table. The rest come from `es_deep_inspector.py`: it reads each index mapping and sends a read-only `POST /<index>/_search`.

Stop the node with Ctrl+C.

## Output

| Path | Content |
|---|---|
| `scan_results.txt` | One line per finding, highest score first |
| `critical_findings.txt` | Findings with a score of 30 or more |
| `scan_results.json` | All findings with full detail |
| `scan_results.json.manifest.json` | Input hash and settings, used for the cache |
| `module_summaries/<module>_summary.txt` | Short per-module list for review |
| `critical_reports/<severity>/<target>/` | Report packages for confirmed findings |

| Score | Severity | Report package |
|---|---|---|
| 50 or more | critical | yes, with PNG images |
| 30–49 | high | yes |
| 10–29 | medium | yes |
| under 10 | low | no |

A report package is written only for confirmed findings:

- **Elasticsearch:** the endpoint answered without authentication, matched at least one data rule, and exposed a cluster name, version or index list.
- **Laravel:** an HTTP response contains Laravel markers together with debug output or leaked variable names.
- **S3:** anonymous access is proven by HTTP status codes. For medium, a public bucket `HEAD` is enough. High and critical need a public listing with object keys or a publicly readable object. A bucket name that merely looks sensitive is not reported.
- **TruffleHog:** at least one secret that TruffleHog marked as verified.

Each package contains:

- `report.md`: summary, confirmation basis, impact, `curl` commands that reproduce the finding without credentials, evidence, remediation, and how to check the fix;
- `evidence.json`: the structured evidence, with sample data redacted;
- `proof_snapshot.html` and `proof_snapshot.svg`;
- for critical findings only: `proof_screenshot.png`, `proof_screenshot_impact.png` and `proof_screenshot_validation.png`.

**Cache.** A run can reuse the previous results. This happens when `scan_results.json` and its manifest match:

- the SHA-256 of the input file;
- the module list;
- the delimiter;
- the sample size.

In that case the scanner skips the network scan and only regenerates the text files and report packages. Use `--force-scan` to scan again.

## Triage

`es_results_analyzer.py` filters and exports `scan_results.json`:

```bash
python3 es_results_analyzer.py -i scan_results.json --stats
python3 es_results_analyzer.py -i scan_results.json --module laravel_debug -o laravel.json
python3 es_results_analyzer.py -i scan_results.json --min-score 30 -o high_signal.json
python3 es_results_analyzer.py -i scan_results.json --detection ransomware_note -o ransomware_notes.json
python3 es_results_analyzer.py -i scan_results.json --markdown-report security_report.md
python3 es_results_analyzer.py -i scan_results.json --export-csv results.csv
python3 es_results_analyzer.py -i scan_results.json --min-score 50 --export-urls urls.txt
```

`ransomware_note` marks clusters that already contain a ransom note, which usually means the data was already wiped. Handling those separately keeps them from crowding out the remaining findings.

## Tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```

What the tests cover:

- target parsing and de-duplication;
- IP filtering and the module list;
- the result cache;
- the S3 module and the TruffleHog adapter;
- the Elasticsearch module: the request sequence, the `_search` size cap of 100, ignoring services without the Elasticsearch tagline, and keeping document values out of results;
- the Laravel debug module: detection requires both a Laravel marker and a debug or secret signal, only secret names are stored, placeholder values are ignored, and `security.txt` is requested only after a detection;
- report packages for all four modules;
- masking of e-mail addresses and phone numbers in the `es_deep_inspector.py` output files;
- the [local demo](#local-demo): the `elasticsearch` module and `es_deep_inspector.py` against `demo/fake_es.py`, over real HTTP on `127.0.0.1`.

The other tests mock HTTP requests, the TruffleHog subprocess and the screenshot browser, so the suite needs no network access beyond the loopback interface. GitHub Actions runs it on Python 3.10 and 3.14.

## Project layout

```text
scanner.py                 entry point: target loading, module runner, outputs, cache
modules/
  base.py                  ScanTarget, ModuleResult, ScannerModule
  registry.py              available modules
  elasticsearch.py         adapter around es_advanced_scanner.py
  laravel_debug.py
  s3_bucket_impact.py
  trufflehog_s3.py
  reporter.py              report packages and evidence images
tests/                     unit tests
demo/fake_es.py            fake Elasticsearch node with synthetic data, for the local demo
es_advanced_scanner.py     original Elasticsearch scanner, used by the elasticsearch module
es_results_analyzer.py     filtering and export for scan_results.json
es_deep_inspector.py       legacy: detailed inspection of one Elasticsearch host
scan.sh                    legacy wrapper for es_advanced_scanner.py
automated_pipeline.sh      legacy wrapper for es_advanced_scanner.py
INSTALL.txt                documentation of the original v2.0 Elasticsearch scanner
USAGE.txt                  documentation of the original v2.0 Elasticsearch scanner
CHANGELOG.md               documentation of the original v2.0 Elasticsearch scanner
```

The legacy tools still work on their own, for example `python3 es_advanced_scanner.py -i targets.csv` or `python3 es_deep_inspector.py http 127.0.0.1 9200`.

## Adding a module

1. In `modules/`, subclass `ScannerModule`:
   - set `name` (it must match `^[a-z][a-z0-9_]*$`) and `description`;
   - implement `scan()` so that it yields `ModuleResult` objects;
   - override `supports_target()` if the module handles only some targets.
2. Register an instance in `AVAILABLE_MODULES` in `modules/registry.py`.
3. For report packages, add a confirmation rule for the module in `modules/reporter.py`. Without one, its findings appear only in the text and JSON outputs.

## Limitations

- The Elasticsearch rules match keywords as substrings of the sampled JSON, so common words cause false positives (the [local demo](#local-demo) shows two). Check the matched keywords before reporting a finding.
- The only rate limiting is the number of worker threads (`-w`).

## License

[MIT](LICENSE)
