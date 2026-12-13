import base64
import hashlib
import hmac
import json
import secrets
from typing import Iterable, List

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError
from cryptography.fernet import Fernet, InvalidToken
import pyotp

from app.core.config import get_settings


_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _password_hasher.verify(hashed_password, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(hashed_password: str) -> bool:
    return _password_hasher.check_needs_rehash(hashed_password)


def generate_opaque_token(n_bytes: int = 32) -> str:
    """Generate a cryptographically random URL-safe token."""
    return secrets.token_urlsafe(n_bytes)


def hash_token(token: str) -> str:
    """Hash an opaque session/CSRF/invite token with SHA-256 for storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_compare(val_a: str, val_b: str) -> bool:
    return hmac.compare_digest(val_a.encode("utf-8"), val_b.encode("utf-8"))


def _get_fernet() -> Fernet:
    raw_key = get_settings().FIELD_ENCRYPTION_KEY.encode("utf-8")
    try:
        return Fernet(raw_key)
    except ValueError:
        derived = base64.urlsafe_b64encode(hashlib.sha256(raw_key).digest())
        return Fernet(derived)


def encrypt_sensitive_value(plaintext: str) -> str:
    """Encrypt a sensitive string with Fernet (AES-128-CBC + HMAC-SHA256)."""
    if plaintext == "":
        return ""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_sensitive_value(ciphertext: str) -> str:
    """Decrypt a sensitive Fernet ciphertext string."""
    if ciphertext == "":
        return ""
    try:
        return _get_fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Unable to decrypt sensitive field with configured key") from exc


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def build_totp_uri(secret: str, email: str, issuer: str = "ClearShield") -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def verify_totp_code(secret: str, code: str) -> bool:
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    return pyotp.TOTP(secret).verify(cleaned, valid_window=1)


def generate_recovery_codes(count: int = 8) -> List[str]:
    return [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(count)]


def hash_recovery_codes(codes: Iterable[str]) -> str:
    hashed = [hash_token(code.strip().upper()) for code in codes]
    return json.dumps(hashed)


def consume_recovery_code(stored_json: str, candidate: str) -> tuple[bool, str]:
    """Validate and consume a single-use recovery code. Returns (matched, updated_json)."""
    hashed_list: List[str] = json.loads(stored_json or "[]")
    candidate_hash = hash_token(candidate.strip().upper())
    for idx, item in enumerate(hashed_list):
        if constant_time_compare(item, candidate_hash):
            remaining = hashed_list[:idx] + hashed_list[idx + 1 :]
            return True, json.dumps(remaining)
    return False, stored_json
