from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Tuple


class PQCUnavailableError(RuntimeError):
    """Raised when an ML-DSA-65 capable backend is not installed."""


@dataclass(frozen=True)
class PQCSignatureEnvelope:
    algorithm: str
    artifact_sha256: str
    public_key_b64: str
    signature_b64: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "artifact_sha256": self.artifact_sha256,
            "public_key_b64": self.public_key_b64,
            "signature_b64": self.signature_b64,
        }

    @classmethod
    def from_dict(cls, payload: Dict[str, Any]) -> "PQCSignatureEnvelope":
        return cls(
            algorithm=str(payload["algorithm"]),
            artifact_sha256=str(payload["artifact_sha256"]),
            public_key_b64=str(payload["public_key_b64"]),
            signature_b64=str(payload["signature_b64"]),
        )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_oqs() -> Any:
    try:
        import oqs  # type: ignore
    except ImportError as exc:
        raise PQCUnavailableError(
            "ML-DSA-65 requires 'liboqs-python'. Install optional extra with: pip install 'sbom-ext-suite[pqc]'"
        ) from exc
    return oqs


def generate_keypair_mldsa65() -> Tuple[bytes, bytes]:
    oqs = _load_oqs()
    with oqs.Signature("ML-DSA-65") as signer:
        public_key = signer.generate_keypair()
        secret_key = signer.export_secret_key()
    return public_key, secret_key


def sign_artifact_mldsa65(artifact_path: Path, secret_key: bytes, public_key: bytes) -> PQCSignatureEnvelope:
    oqs = _load_oqs()
    file_hash = sha256_file(artifact_path)
    message = file_hash.encode("utf-8")
    with oqs.Signature("ML-DSA-65", secret_key=secret_key) as signer:
        signature = signer.sign(message)
    return PQCSignatureEnvelope(
        algorithm="ML-DSA-65",
        artifact_sha256=file_hash,
        public_key_b64=base64.b64encode(public_key).decode("ascii"),
        signature_b64=base64.b64encode(signature).decode("ascii"),
    )


def verify_artifact_mldsa65(artifact_path: Path, envelope: PQCSignatureEnvelope) -> bool:
    if envelope.algorithm != "ML-DSA-65":
        raise ValueError(f"Unsupported PQC algorithm: '{envelope.algorithm}'. Expected 'ML-DSA-65'.")
    oqs = _load_oqs()
    current_hash = sha256_file(artifact_path)
    if current_hash != envelope.artifact_sha256:
        return False
    public_key = base64.b64decode(envelope.public_key_b64.encode("ascii"))
    signature = base64.b64decode(envelope.signature_b64.encode("ascii"))
    with oqs.Signature("ML-DSA-65") as verifier:
        return bool(verifier.verify(current_hash.encode("utf-8"), signature, public_key))


def write_signature_envelope(sig_path: Path, envelope: PQCSignatureEnvelope) -> None:
    sig_path.write_text(json.dumps(envelope.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_signature_envelope(sig_path: Path) -> PQCSignatureEnvelope:
    data = json.loads(sig_path.read_text(encoding="utf-8"))
    return PQCSignatureEnvelope.from_dict(data)
