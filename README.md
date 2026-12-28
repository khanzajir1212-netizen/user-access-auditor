# User Access Auditor

A Python tool that reads a CSV list of user accounts and flags common access control problems, such as admins without MFA and accounts nobody uses anymore.

All accounts in `sample_users.csv` are made up.

## What It Flags

| Finding | Severity | Why It Matters |
|---------|----------|----------------|
| Admin account without MFA | HIGH | One stolen password gives an attacker full control |
| Admin role outside IT | HIGH | Breaks least privilege |
| MFA not enabled | MEDIUM | The password is the only protection |
| No login in 90+ days, or never | MEDIUM | Unused accounts can be taken over without anyone noticing |
| Disabled account still has admin role | MEDIUM | Admin access comes back if the account is re-enabled |
| Password over 365 days old, or no date on record | LOW | Old passwords are more likely to have leaked |

## Demo

```
============================================================
User Access Audit - 2026-12-01
============================================================
[HIGH  ] dpatel       Admin account without MFA
[HIGH  ] dpatel       Admin role outside IT (Marketing)
[MEDIUM] bchen        MFA not enabled
[MEDIUM] ejohnson     No login in 182 days
[MEDIUM] gsmith       Disabled account still has admin role
[MEDIUM] temp01       MFA not enabled
[MEDIUM] temp01       Account has never logged in
[LOW   ] fnguyen      Password is 456 days old
------------------------------------------------------------
Accounts checked: 8
Accounts flagged: 6
HIGH: 2
MEDIUM: 5
LOW: 1
```

## Installation

No dependencies — uses only the Python standard library.

```bash
git clone https://github.com/khanzajir1212-netizen/user-access-auditor.git
cd user-access-auditor
python3 access_auditor.py sample_users.csv --date 2026-12-01
```

## Usage

```bash
# Audit a file using today's date
python3 access_auditor.py users.csv

# Use stricter limits
python3 access_auditor.py users.csv --stale-days 60 --password-days 180
```

The CSV needs these columns: `username`, `department`, `role`, `mfa_enabled`, `last_login`, `password_last_set`, `status`. Dates use `YYYY-MM-DD`.

## How It Works

The script loads each account as a dictionary and runs it through `audit_user()`, which returns a list of findings. Results are sorted so the most serious ones appear first.

Disabled accounts are only checked for leftover admin rights, since nobody can log in to them.

## Limitations

- Works from an exported CSV, not a live connection to Active Directory
- Assumes only IT should have admin rights (change `ADMIN_DEPARTMENTS` in the script to adjust this)
- Findings need a person to review them, because some exceptions are legitimate

## Future Improvements

- Save the report to a CSV file
- Read exports directly from Active Directory or Microsoft Entra ID
- Support an approved exceptions list

## Author

**Zajir Khan** — Cybersecurity Student at Collin College
GitHub: [@khanzajir1212-netizen](https://github.com/khanzajir1212-netizen)
