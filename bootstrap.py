"""Decrypt the application bundle into this directory. Prints no secrets."""
import base64
import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENC = ROOT / "app.bundle.enc"
MARKER = ROOT / ".bundle_ready"
MAGIC = b"SIMMIENC1"
AAD = b"simmi-bundle-v1"


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM
    except ImportError:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "-q", "cryptography==43.0.3"],
            stdout=subprocess.DEVNULL,
        )
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM


def main() -> None:
    if MARKER.exists() and (ROOT / "main.py").exists():
        return
    raw = os.environ.get("SIMMI_BUNDLE_KEY", "").strip()
    if not raw:
        print("SIMMI_BUNDLE_KEY is not set", file=sys.stderr)
        sys.exit(1)
    try:
        key = base64.b64decode(raw)
    except Exception:
        print("SIMMI_BUNDLE_KEY is not valid base64", file=sys.stderr)
        sys.exit(1)
    if len(key) != 32:
        print("SIMMI_BUNDLE_KEY must decode to 32 bytes", file=sys.stderr)
        sys.exit(1)
    blob = ENC.read_bytes()
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 12 + 16:
        print("bundle format is not recognized", file=sys.stderr)
        sys.exit(1)
    nonce = blob[len(MAGIC):len(MAGIC) + 12]
    ct = blob[len(MAGIC) + 12:]
    try:
        data = _aesgcm()(key).decrypt(nonce, ct, AAD)
    except Exception:
        print("bundle decryption failed", file=sys.stderr)
        sys.exit(1)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        tf.extractall(ROOT)
    MARKER.write_text("ok\n")
    print("bundle ready")


if __name__ == "__main__":
    main()
