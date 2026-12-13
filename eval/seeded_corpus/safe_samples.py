"""Seeded clean/parameterized code samples (negative corpus — must minimize false positives)."""

import subprocess
import yaml


def get_invoice_safe(cursor, account_id: str):
    return cursor.execute("SELECT * FROM invoices WHERE account_id = ?", (account_id,))


def run_diag_safe(hostname: str):
    return subprocess.run(["ping", "-c", "1", hostname], shell=False, check=False)


def parse_config_safe_yaml(raw_blob: str):
    return yaml.safe_load(raw_blob)
