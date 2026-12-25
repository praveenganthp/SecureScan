import base64
import hashlib
import json
from typing import Any, Dict

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import get_settings


class EncryptionConfigError(RuntimeError):
    pass


def _get_fernet() -> Fernet:
    settings = get_settings()
    key = (settings.SECURESCAN_ENCRYPTION_KEY or "").strip()
    if not key:
        if settings.APP_ENV in ("production", "staging"):
            raise EncryptionConfigError(
                "SECURESCAN_ENCRYPTION_KEY must be configured in staging/production"
            )
        # Derive a deterministic dev key from JWT_SECRET_KEY only in local development/testing
        digest = hashlib.sha256(settings.JWT_SECRET_KEY.encode("utf-8")).digest()
        key = base64.urlsafe_b64encode(digest).decode("utf-8")
    try:
        return Fernet(key.encode("utf-8"))
    except Exception as exc:
        raise EncryptionConfigError(f"Invalid SECURESCAN_ENCRYPTION_KEY: {exc}") from exc


def encrypt_secret(plaintext: str) -> str:
    if not plaintext:
        return ""
    f = _get_fernet()
    return f.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    f = _get_fernet()
    try:
        return f.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise EncryptionConfigError("Failed to decrypt stored secret with current encryption key") from exc


def encrypt_json(data: Dict[str, Any]) -> str:
    return encrypt_secret(json.dumps(data, separators=(",", ":")))


def decrypt_json(ciphertext: str) -> Dict[str, Any]:
    if not ciphertext:
        return {}
    raw = decrypt_secret(ciphertext)
    return json.loads(raw) if raw else {}
