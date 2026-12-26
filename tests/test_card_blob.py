"""FR-05 / NFR-04 test: the face template on the card works only on that card and cannot be changed.

Seals a template exactly as enrollment does (AES-GCM, card number as authenticated data),
then tries the attacks of TC-05: copy the 157 bytes to another card, change one byte,
use another station key. Every attack must be refused. Needs opencv (imported by face_engine).

Run from the repository root:
    python tests/test_card_blob.py
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "software"))
import face_engine as FE  # noqa: E402


def refused(fn) -> bool:
    try:
        fn()
        return False
    except Exception:
        return True


def run(verbose: bool = True) -> bool:
    key = os.urandom(32)
    vec = np.random.default_rng(7).normal(size=128).astype(np.float32)   # stands in for a real SFace vector
    template = FE.quantize(vec)
    blob = FE.seal_template(key, "A3F09C12", template)
    changed = bytearray(blob)
    changed[60] ^= 0x01
    cases = [
        ("157 bytes on the card (1 version + 12 nonce + 128 template + 16 tag)", len(blob) == 157),
        ("Own card: template opens and is unchanged", FE.open_template(key, "A3F09C12", blob) == template),
        ("8-bit template keeps the similarity (cosine > 0.999)",
         FE.cosine(vec, FE.dequantize(template)) > 0.999),
        ("Copied to another card (other card number): refused", refused(lambda: FE.open_template(key, "C0FFEE01", blob))),
        ("One byte changed: refused", refused(lambda: FE.open_template(key, "A3F09C12", bytes(changed)))),
        ("Opened with another station key: refused", refused(lambda: FE.open_template(os.urandom(32), "A3F09C12", blob))),
        ("Cut short (156 bytes): refused", refused(lambda: FE.open_template(key, "A3F09C12", blob[:-1]))),
        ("Same template sealed twice gives different bytes (random nonce)", FE.seal_template(key, "A3F09C12", template) != blob),
    ]
    if verbose:
        for name, ok in cases:
            print(f"[{'GECTI' if ok else 'KALDI'}] {name}")
    return all(ok for _, ok in cases)


def test_card_blob():
    assert run(verbose=False)


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
