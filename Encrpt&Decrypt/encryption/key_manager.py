
import secrets

from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Generate a random File Encryption Key
def generate_fek():
    fek = secrets.token_bytes(32)
    return fek


# Generate a random salt for Argon2id
def generate_salt():
    salt = secrets.token_bytes(16)
    return salt


# Convert user password into a Key Encryption Key
def derive_kek(password, salt):

    kek = hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32,
        type=Type.ID
    )

    return kek
# Encrypt (wrap) the FEK using the KEK
def wrap_fek(fek, kek):

    nonce = secrets.token_bytes(12)

    wrapped_fek = AESGCM(kek).encrypt(
        nonce,
        fek,
        b"CYBERSHIELD|FEK|PASSWORD|v1"
    )

    return nonce, wrapped_fek


# Decrypt (unwrap) the FEK using the KEK
def unwrap_fek(nonce, wrapped_fek, kek):

    fek = AESGCM(kek).decrypt(
        nonce,
        wrapped_fek,
        b"CYBERSHIELD|FEK|PASSWORD|v1"
    )

    return fek