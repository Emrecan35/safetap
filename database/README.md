# Local database (SQLite)

SafeTap has **no central database**: the face template stays on the passenger's card.
The gate's computer keeps signed CSV and JSON files in `data/` as evidence. This folder
builds a **local SQLite database** from those files so the records can be queried with SQL.
It is one file on the gate's computer, needs no server and contains **no face data**.

| File | What it does |
|---|---|
| `schema.sql` | 13 tables in third normal form (report Section 8, Figure 8.1), keys, CHECK rules and the view `v_gecis` |
| `build_db.py` | Rebuilds the database from the signed files |
| `queries.sql` | Eight example queries (lawful request, decisions per card, alerts per day, ...) |

## Use

Run from the repository root (Python's built-in `sqlite3`, nothing to install):

```
python database/build_db.py            # data/  ->  data/safetap.db
python database/build_db.py --ornek    # example: docs/examples/safetap_ornek.db (10 illustrative records)
```

Options: `--data <folder>`, `--keys <folder>`, `--out <file>`.

Open the `.db` file with a SQLite viewer such as DB Browser for SQLite and paste a query
from `queries.sql` (Execute SQL tab, Ctrl+Enter).

## Rules

* The signed files stay the evidence; the database can always be rebuilt from them.
* `data/safetap.db` is not committed (it holds card numbers). Only the example database
  in `docs/examples/` is in the repository, and its records are illustrative.
* Test: `python tests/test_database.py`.
