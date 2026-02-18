"""
Cryptography utilities for the password manager.

Security design:
1. User master passwords: Hashed with bcrypt (one-way, cannot be recovered)
2. Website credentials: Encrypted with AES-256-GCM (symmetric, decryptible with key)
3. Encryption key: Derived from master password using PBKDF2-HMAC-SHA256
   - The derived key is never stored; it's recreated on each login
   - Each credential has its own salt for key derivation (per-credential encryption)
"""

import os
import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
import bcrypt


def hash_password(password: str) -> str:
    """
    Hash a password using bcrypt.

    Bcrypt is a strong, adaptive hashing algorithm that:
    - Automatically includes a salt (prevents rainbow table attacks)
    - Is slow by design (mitigates brute-force attacks)
    - Returns a string that includes algorithm, cost, and hash

    Args:
        password: Plaintext password to hash

    Returns:
        Bcrypt hash string (safe to store in database)
    """
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    """
    Verify a password against a bcrypt hash.

    Uses constant-time comparison to prevent timing attacks.

    Args:
        password: Plaintext password to verify
        hashed: Stored bcrypt hash

    Returns:
        True if password matches, False otherwise
    """
    return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))


def derive_key_from_password(password: str, salt: bytes) -> bytes:
    """
    Derive a 256-bit encryption key from the user's master password using PBKDF2.

    PBKDF2 (Password-Based Key Derivation Function 2):
    - Uses HMAC-SHA256 as the pseudo-random function
    - High iteration count makes brute-force attacks infeasible
    - Unique salt per credential prevents rainbow table attacks
    - The derived key is used for AES-256-GCM encryption

    Args:
        password: User's master password (plaintext, only in memory during session)
        salt: Random salt (stored with encrypted data, unique per credential)

    Returns:
        32-byte key suitable for AES-256
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_credential(plaintext: str, master_password: str, salt: bytes = None) -> tuple[str, bytes]:
    """
    Encrypt a credential (e.g., website password) using AES-256-GCM.

    AES-GCM (Galois/Counter Mode):
    - Provides both confidentiality and authenticity (detects tampering)
    - Uses a 96-bit nonce (random per encryption) for uniqueness
    - Produces ciphertext + authentication tag

    Args:
        plaintext: The credential to encrypt (e.g., website password)
        master_password: User's master password for key derivation
        salt: Optional salt; if None, a new random salt is generated

    Returns:
        Tuple of (base64-encoded ciphertext+nonce+tag, salt)
    """
    if salt is None:
        salt = os.urandom(32)

    key = derive_key_from_password(master_password, salt)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # 96-bit nonce recommended for GCM

    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)

    # Combine nonce + ciphertext (ciphertext includes auth tag in GCM)
    # Format: salt (32) + nonce (12) + ciphertext
    combined = salt + nonce + ciphertext
    return base64.b64encode(combined).decode("utf-8"), salt


def decrypt_credential(encrypted_b64: str, master_password: str) -> str:
    """
    Decrypt a credential using the user's master password.

    Args:
        encrypted_b64: Base64-encoded encrypted data (salt + nonce + ciphertext)
        master_password: User's master password for key derivation

    Returns:
        Decrypted plaintext credential

    Raises:
        ValueError: If decryption fails (wrong password or tampered data)
    """
    combined = base64.b64decode(encrypted_b64)
    salt = combined[:32]
    nonce = combined[32:44]
    ciphertext = combined[44:]

    key = derive_key_from_password(master_password, salt)
    aesgcm = AESGCM(key)

    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")
