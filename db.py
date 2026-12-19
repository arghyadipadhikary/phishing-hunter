"""SQLite storage."""
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

DEFAULT_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'hunter.db')

COLS = [
    'domain', 'score', 'verdict', 'status', 'reasons', 'age_days', 'cert_age', 'registrar',
    'http_status', 'title', 'login_form', 'login_prompt', 'brand_in_title', 'external_form',
    'cf_blocked', 'final_url', 'a', 'aaaa', 'mx', 'ns',
]


def save(records, target, path=DEFAULT_DB):
    if not records:
        return
    now = datetime.now(timezone.utc).isoformat()
    rows = []
    for r in records:
        vals = [json.dumps(r.get(c)) if isinstance(r.get(c), (list, set)) else r.get(c) for c in COLS]
        rows.append([target, *vals, now])

    placeholders = ','.join('?' * (len(COLS) + 2))
    col_defs = ', '.join(f'{c} TEXT' for c in COLS)
    with closing(sqlite3.connect(path)) as con, con:
        con.execute(
            f'CREATE TABLE IF NOT EXISTS findings_v5('
            f'target TEXT, {col_defs}, seen TEXT, PRIMARY KEY(target, domain))'
        )
        con.executemany(f'INSERT OR REPLACE INTO findings_v5 VALUES ({placeholders})', rows)
