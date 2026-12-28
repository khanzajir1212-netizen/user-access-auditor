#!/usr/bin/env python3
"""
User Access Auditor
Reads a CSV list of user accounts and flags common access control problems.
"""

import argparse
import csv
import sys
from datetime import date, datetime

REQUIRED_COLUMNS = {
    "username", "department", "role", "mfa_enabled",
    "last_login", "password_last_set", "status",
}

# Departments where admin rights are expected
ADMIN_DEPARTMENTS = {"it"}

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def days_since(date_text, today):
    """Return the number of days since a YYYY-MM-DD date, or None if blank."""
    if not date_text:
        return None
    return (today - datetime.strptime(date_text, "%Y-%m-%d").date()).days


def audit_user(user, today, stale_days, password_days):
    """Check one account and return a list of (severity, message) findings."""
    findings = []
    is_admin = user["role"].lower() == "admin"
    has_mfa = user["mfa_enabled"].lower() == "yes"

    # Disabled accounts can't log in, so only check for leftover admin rights
    if user["status"].lower() == "disabled":
        if is_admin:
            findings.append(("MEDIUM", "Disabled account still has admin role"))
        return findings

    if not has_mfa:
        if is_admin:
            findings.append(("HIGH", "Admin account without MFA"))
        else:
            findings.append(("MEDIUM", "MFA not enabled"))

    if is_admin and user["department"].lower() not in ADMIN_DEPARTMENTS:
        findings.append(("HIGH", f"Admin role outside IT ({user['department']})"))

    login_age = days_since(user["last_login"], today)
    if login_age is None:
        findings.append(("MEDIUM", "Account has never logged in"))
    elif login_age > stale_days:
        findings.append(("MEDIUM", f"No login in {login_age} days"))

    password_age = days_since(user["password_last_set"], today)
    if password_age is None:
        findings.append(("LOW", "No password change on record"))
    elif password_age > password_days:
        findings.append(("LOW", f"Password is {password_age} days old"))

    return findings


def load_users(path):
    """Read the CSV file and make sure it has the columns we need."""
    with open(path, newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)
        missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"missing columns: {', '.join(sorted(missing))}")
        return [
            {column: (row[column] or "").strip() for column in REQUIRED_COLUMNS}
            for row in reader
        ]


def main():
    parser = argparse.ArgumentParser(description="Audit user accounts from a CSV file.")
    parser.add_argument("csv_file", help="CSV file of user accounts")
    parser.add_argument("--stale-days", type=int, default=90,
                        help="days without a login before an account is stale (default: 90)")
    parser.add_argument("--password-days", type=int, default=365,
                        help="maximum password age in days (default: 365)")
    parser.add_argument("--date", type=date.fromisoformat, default=date.today(),
                        help="audit date as YYYY-MM-DD (default: today)")
    args = parser.parse_args()

    results = []
    try:
        users = load_users(args.csv_file)
        for user in users:
            for severity, message in audit_user(
                user, args.date, args.stale_days, args.password_days
            ):
                results.append((severity, user["username"], message))
    except (OSError, ValueError) as error:
        sys.exit(f"Error: {error}")

    results.sort(key=lambda result: SEVERITY_ORDER[result[0]])

    print("=" * 60)
    print(f"User Access Audit - {args.date}")
    print("=" * 60)
    for severity, username, message in results:
        print(f"[{severity:<6}] {username:<12} {message}")

    flagged = len({username for _, username, _ in results})
    print("-" * 60)
    print(f"Accounts checked: {len(users)}")
    print(f"Accounts flagged: {flagged}")
    for level in SEVERITY_ORDER:
        print(f"{level}: {sum(1 for result in results if result[0] == level)}")


if __name__ == "__main__":
    main()
