# 🔐 VaultScrub

**Find and redact secrets & personal data in your files — 100% offline.**

VaultScrub scans text files and folders for emails, phone numbers, payment
cards, Aadhaar & PAN numbers, US SSNs, cloud/AI API keys, private keys and
passwords in plain sight — then can produce a redacted copy you can safely
share, commit, or archive. It runs entirely on your machine with a single
Python file: **no dependencies, no accounts, no uploads, no telemetry.**

🌐 **Project page:** https://fairooz-rubayet.github.io/vaultscrub/

## Detect

| Type | Examples detected |
|---|---|
| Email | `alice@example.com` |
| Phone | `+91 98765 43210`, `(555) 010-1234`, international `+CC …` |
| Payment card | 13–19 digit numbers passing the Luhn checksum |
| Aadhaar | `2345 6789 0123` (grouped or continuous 12-digit) |
| PAN (India) | `ABCDE1234F` |
| US SSN | `123-45-6789` (with area/group/serial sanity checks) |
| AWS access key | `AKIA…` |
| GitHub token | `ghp_…`, `github_pat_…` |
| OpenAI key | `sk-…` |
| Private key | whole `-----BEGIN … PRIVATE KEY----- … -----END …-----` blocks |
| Secrets in code/config | `password = "…"`, `api_key = '…'` assignments |
| IPv4 addresses *(opt-in `--include-ips`)* | `192.168.1.1` |

Reports only ever show a **masked preview** (`a***@e***.com`, `AK***LE`) —
VaultScrub never prints the full secret it found.

## Install

Nothing to install beyond Python 3.9+:

```bash
git clone https://github.com/fairooz-rubayet/vaultscrub.git
cd vaultscrub
python vaultscrub.py --help
```

## Usage

```bash
# Scan a file or a whole folder (exit code 1 if anything is found — CI friendly)
python vaultscrub.py scan ./my-folder

# Same, plus a machine-readable JSON report
python vaultscrub.py scan ./my-folder --json report.json

# Write a redacted copy you can safely share (originals are never modified)
python vaultscrub.py redact ./my-folder --out ./my-folder-redacted

# Try it on built-in FAKE demo data
python vaultscrub.py demo

# Also flag IP addresses (off by default to cut noise)
python vaultscrub.py scan ./my-folder --include-ips
```

Example output:

```
notes.txt:2  [medium] email  a***@e***.com
notes.txt:2  [high] credit_card  41***11
config.py:7  [high] generic_secret  co***le

Found 3 item(s) in 12 file(s): credit_card=1, email=1, generic_secret=1
```

Redaction replaces each find with a clear placeholder, e.g.
`[REDACTED_EMAIL]`, `[REDACTED_CREDIT_CARD]`, `[REDACTED_SECRET]` — keeping
`password = "[REDACTED_SECRET]"` readable while the secret is gone.

## Good to know

- Binary files and files over 20 MB are skipped (tune with `--max-size-mb`);
  common junk folders (`.git`, `node_modules`, venvs…) are skipped too.
- Dotfiles such as `.env` **are** scanned — that's often where the secrets are.
- Detection is pattern-based, so expect occasional false positives (safe
  direction for a privacy tool) and possible misses on heavily obfuscated
  data. Card numbers must pass Luhn, SSNs must pass basic SSA sanity checks.
- Always review the redacted output before sharing it.

## Tests

```bash
python -m unittest discover -v
```

## License

MIT — free for personal and commercial use. See [LICENSE](LICENSE).

Made to help you share files without leaking the secrets hiding inside them.
