# Tests and benchmarks

## Automated tests (run from the repository root)

| Test | Checks | Requirement | Result (21 Dec 2026) |
|---|---|---|---|
| `python tests/test_log_tamper.py` | A signed log is changed, extended, shortened, reordered and saved from Excel; the log check must catch each change. Deleting the newest line must be caught by the seal (anchor). | NFR-06, FR-11 | 9 of 9 cases caught |
| `python tests/test_export_register.py` | A lawful-request export holds only the named card and period, passes the public-key check, and the request register keeps authority, document number and reason in separate columns; an old one-column register is upgraded. | FR-12 | Passed |
| `python tests/test_retention.py` | A day older than 90 days is deleted with a deletion record; new lines continue the chain; the log check still passes. | FR-13 | Passed |
| `python tests/test_database.py` | The local SQLite database is built from a signed log with a deleted day, a seal, a time stamp and a lawful request; no foreign key is broken and there is no face table. | Report Section 8.3 | Passed |
| `python tests/test_card_blob.py` | The 157-byte card data opens only on its own card: copying it to another card number, changing one byte, using another key or cutting it short is refused; every write uses a new nonce. | FR-05, NFR-04 | 8 of 8 checks passed |

All tests use a temporary folder and never touch `data/`. A software key plays the
gate's Ed25519 key (on the real gate the key never leaves the NodeMCU). They also run
with `python -m pytest tests`.

## Planned benchmarks

| Test | Measures | Objective |
|---|---|---|
| LFW benchmark (6,000 standard pairs) | False acceptance and false rejection rates, before and after 8-bit compression | OBJ-02 |
| Volunteer sessions (normal light, low light, glare) | Confusion matrix per condition | OBJ-02, NFR-09 |
| Latency test (≥ 200 taps) | Median and 95th-percentile time from tap to decision, per stage | OBJ-01, NFR-01 |

The volunteer sessions start after the consent form is approved.
