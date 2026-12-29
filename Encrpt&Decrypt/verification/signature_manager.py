import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)

from cryptography.hazmat.primitives import serialization


KEY_FOLDER = "keys"


def save_signature_keys(private_key, public_key):

    os.makedirs(KEY_FOLDER, exist_ok=True)

    # Save private key
    private_path = os.path.join(KEY_FOLDER, "private_key.pem")

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            b"ChangeThisToAStrongPassphrase"
        )
    )

    with open(private_path, "wb") as file:
        file.write(private_bytes)

    # Save public key
    public_path = os.path.join(KEY_FOLDER, "public_key.pem")

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open(public_path, "wb") as file:
        file.write(public_bytes)

    print("Signature keys saved successfully.")


def load_private_key(passphrase):

    private_path = os.path.join(KEY_FOLDER, "private_key.pem")

    with open(private_path, "rb") as file:
        private_bytes = file.read()

    private_key = serialization.load_pem_private_key(
        private_bytes,
        password=passphrase.encode("utf-8")
    )

    return private_key


def load_public_key():

    public_path = os.path.join(KEY_FOLDER, "public_key.pem")

    with open(public_path, "rb") as file:
        public_bytes = file.read()

    public_key = serialization.load_pem_public_key(public_bytes)

    return public_key