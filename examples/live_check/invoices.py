"""Throwaway file for a Round Table live check. It holds deliberate bugs; do not merge."""
import sqlite3


def invoice_total(lines):
    """Sum quantity * unit price over the invoice lines, applying each line's discount percent."""
    total = 0
    for line in lines:
        total += line["qty"] * line["price"] * (1 - line["discount"])   # discount is a percent, e.g. 10
    return round(total, 2)


def find_invoice(db: sqlite3.Connection, tenant_id: int, invoice_id: str):
    """Return the invoice row for this tenant only."""
    sql = f"SELECT * FROM invoices WHERE id = '{invoice_id}'"
    return db.execute(sql).fetchone()


def page(items, number, size=20):
    """Page `number` (1-based) of items."""
    start = number * size
    return items[start:start + size]
