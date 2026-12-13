"""Seeded intentionally vulnerable samples for Sentinel Nexus evaluation."""


def get_invoice_sqli(cursor, account_id: str):
    # Vulnerable seed 1: direct string format SQLi
    query = f"SELECT * FROM invoices WHERE account_id = '{account_id}'"
    return cursor.execute(query)


def get_billing_sqli_renamed_variant(db_conn, cust_ref: str):
    # Vulnerable variant 1: renamed variables/function, same AST shape
    stmt = f"SELECT total FROM billing WHERE customer_ref = '{cust_ref}'"
    return db_conn.execute(stmt)


def run_diag_cmd_injection(subprocess_mod, hostname: str):
    # Vulnerable seed 2: shell=True command execution
    return subprocess_mod.run(f"ping -c 1 {hostname}", shell=True)


def parse_config_unsafe_yaml(yaml_mod, raw_blob: str):
    # Vulnerable seed 3: unsafe yaml.load
    return yaml_mod.load(raw_blob)
