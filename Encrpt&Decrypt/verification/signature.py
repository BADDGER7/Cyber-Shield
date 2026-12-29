from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey
)

from cryptography.exceptions import InvalidSignature


# Generate sender's private and public keys
def generate_signature_keys():

    private_key = Ed25519PrivateKey.generate()

    public_key = private_key.public_key()

    return private_key, public_key


# Sign metadata using sender's private key
def sign_data(private_key, data):

    signature = private_key.sign(data)

    return signature


# Verify signature using sender's public key
def verify_signature(public_key, data, signature):

    try:
        public_key.verify(signature, data)

        return True

    except InvalidSignature:
        return False