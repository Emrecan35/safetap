# Gate public keys

Each turnstile's gate controller (NodeMCU) creates its own Ed25519 key on first start and signs every travel-log row with it. The private key never leaves the gate. The matching **public** key is stored here by `gate_bridge.py verify`, so anyone (an investigator, a court, a passenger's lawyer) can check a log or an export without being able to create fake rows.

| File | Meaning |
|---|---|
| `Bench-01.pub.pem` | first key of the prototype turnstile |
| `Bench-01.<date>.pub.pem` | a later key, added with `--accept-new-gate-key` after the gate was replaced or its flash erased; older rows stay verifiable with the older key |

Commit new `.pub.pem` files to GitHub: the commit date also shows from when each key existed.
