"""SafeTap face engine.

Face detection (YuNet), face templates (SFace), 8-bit compression and
AES-GCM sealing of the template so it can be stored on a card.

The template never leaves this module as a photo: only a 128-value
feature vector is kept, compressed to 128 bytes and encrypted.
"""

from __future__ import annotations

import hashlib
import os
import time
import urllib.request
from pathlib import Path

import cv2
import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MODEL_DIR = Path(__file__).resolve().parent / "models"

MODELS = {
    "detector": (
        "face_detection_yunet_2023mar.onnx",
        "https://media.githubusercontent.com/media/opencv/opencv_zoo/main/models/"
        "face_detection_yunet/face_detection_yunet_2023mar.onnx",
        "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4",
    ),
    "recognizer": (
        "face_recognition_sface_2021dec.onnx",
        "https://media.githubusercontent.com/media/opencv/opencv_zoo/main/models/"
        "face_recognition_sface/face_recognition_sface_2021dec.onnx",
        "0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79",
    ),
}

# OpenCV's published cosine threshold for SFace (99.60% on LFW).
COSINE_THRESHOLD = 0.363

TEMPLATE_BYTES = 128          # 128 values x 1 byte (int8)
BLOB_VERSION = 1
NONCE_BYTES = 12
TAG_BYTES = 16
BLOB_BYTES = 1 + NONCE_BYTES + TEMPLATE_BYTES + TAG_BYTES   # 157 bytes
MIFARE_1K_USER_BYTES = 752    # 16 sectors x 3 blocks x 16 bytes, minus block 0


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_models(model_dir: Path = MODEL_DIR) -> dict[str, Path]:
    """Download the two ONNX models once and verify their checksums."""
    model_dir.mkdir(parents=True, exist_ok=True)
    paths = {}
    for key, (name, url, digest) in MODELS.items():
        path = model_dir / name
        if not path.exists() or _sha256(path) != digest:
            print(f"Model indiriliyor: {name} ...")
            tmp = path.with_suffix(".part")
            urllib.request.urlretrieve(url, tmp)
            if _sha256(tmp) != digest:
                tmp.unlink(missing_ok=True)
                raise RuntimeError(f"{name} indirildi ama dogrulama (SHA-256) tutmadi. Tekrar deneyin.")
            tmp.replace(path)
        paths[key] = path
    return paths


class FaceEngine:
    """Detects the largest face in a frame and turns it into a template."""

    def __init__(self, model_dir: Path = MODEL_DIR, score_threshold: float = 0.8):
        paths = ensure_models(model_dir)
        self.detector = cv2.FaceDetectorYN.create(
            str(paths["detector"]), "", (320, 320), score_threshold, 0.3, 5000
        )
        self.recognizer = cv2.FaceRecognizerSF.create(str(paths["recognizer"]), "")

    def detect(self, frame: np.ndarray):
        """Return the largest detected face row (x, y, w, h, landmarks..., score) or None."""
        h, w = frame.shape[:2]
        self.detector.setInputSize((w, h))
        _, faces = self.detector.detect(frame)
        if faces is None or len(faces) == 0:
            return None
        return max(faces, key=lambda f: f[2] * f[3])

    def embed(self, frame: np.ndarray, face) -> np.ndarray:
        """Aligned 128-value feature vector, L2-normalised."""
        aligned = self.recognizer.alignCrop(frame, face)
        feat = self.recognizer.feature(aligned).astype(np.float32).flatten()
        return feat / (np.linalg.norm(feat) + 1e-12)

    def template_from_frame(self, frame: np.ndarray):
        """Detect + embed with stage timings in milliseconds."""
        t0 = time.perf_counter()
        face = self.detect(frame)
        t1 = time.perf_counter()
        if face is None:
            return None, None, {"detect_ms": (t1 - t0) * 1000}
        vec = self.embed(frame, face)
        t2 = time.perf_counter()
        return vec, face, {"detect_ms": (t1 - t0) * 1000, "embed_ms": (t2 - t1) * 1000}


def cosine(a: np.ndarray, b: np.ndarray) -> float:
    a = a.astype(np.float32)
    b = b.astype(np.float32)
    return float(np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b) + 1e-12))


def quantize(vec: np.ndarray) -> bytes:
    """Compress a feature vector to 128 signed bytes.

    Cosine similarity ignores scale, so the vector is scaled so that its
    largest value maps to 127 and no scale factor needs to be stored.
    """
    peak = float(np.max(np.abs(vec))) or 1.0
    q = np.clip(np.round(vec / peak * 127.0), -127, 127).astype(np.int8)
    return q.tobytes()


def dequantize(data: bytes) -> np.ndarray:
    return np.frombuffer(data, dtype=np.int8).astype(np.float32)


def load_or_create_key(path: Path) -> bytes:
    """256-bit AES key shared by the enrollment station and the gates."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        key = path.read_bytes()
        if len(key) != 32:
            raise RuntimeError(f"{path} bozuk: 32 bayt olmali.")
        return key
    key = AESGCM.generate_key(bit_length=256)
    path.write_bytes(key)
    return key


def seal_template(key: bytes, card_uid: str, template: bytes) -> bytes:
    """Encrypt the template and bind it to the card UID.

    Copying the blob to another card fails, because the UID is used as
    authenticated data.
    """
    if len(template) != TEMPLATE_BYTES:
        raise ValueError("template must be 128 bytes")
    nonce = os.urandom(NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, template, card_uid.encode())
    return bytes([BLOB_VERSION]) + nonce + ct


def open_template(key: bytes, card_uid: str, blob: bytes) -> bytes:
    """Decrypt a card blob. Raises if the blob was altered or moved to another card."""
    if len(blob) != BLOB_BYTES or blob[0] != BLOB_VERSION:
        raise ValueError("kart verisi gecersiz")
    nonce, ct = blob[1:1 + NONCE_BYTES], blob[1 + NONCE_BYTES:]
    return AESGCM(key).decrypt(nonce, ct, card_uid.encode())
