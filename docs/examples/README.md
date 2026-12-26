# Examples

Example of the data given to law enforcement after a lawful request (FR-12, UC-04).
SafeTap has no central database; this export is the only data that leaves the system.

| File | Content |
|---|---|
| `lawful_request_example.csv` | The request: card, period, authority, document number, reason (one row) |
| `lawful_request_records_example.csv` | The travel-log lines of that card in that period (10 rows), linked by `talep_no` |

The files use `;` as separator and UTF-8 with BOM so that Excel (Turkish settings) opens them correctly.

**The 10 records are illustrative.** Their values lie in the ranges measured in the
prototype tests (card holder similarity 0.74–0.87, other person 0.07–0.10, decision
116–143 ms, threshold 0.363), but they are not copied from the real travel log. The
hashes are computed from the row content; they are not real gate signatures. The
authority and document number are examples. A real export is made with the
"Emniyet talebi" dialog of the control panel and also has a signed JSON file and a
readable HTML report.
