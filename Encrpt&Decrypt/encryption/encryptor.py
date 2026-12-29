
import os
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB


def encrypt_file(input_path, output_path, fek):

    aes = AESGCM(fek)

    with open(input_path, "rb") as source:
        with open(output_path, "wb") as destination:

            # File format identifier
            destination.write(b"CSHIELD1")

            chunk_index = 0

            while True:

                chunk = source.read(CHUNK_SIZE)

                if not chunk:
                    break

                # Generate unique nonce for this chunk
                nonce = secrets.token_bytes(12)

                # Bind chunk to its index and file format
                aad = b"CSHIELD1" + chunk_index.to_bytes(8, "big")

                # Encrypt chunk and append authentication tag
                encrypted_chunk = aes.encrypt(
                    nonce,
                    chunk,
                    aad
                )

                # Store nonce
                destination.write(nonce)

                # Store encrypted chunk length
                destination.write(
                    len(encrypted_chunk).to_bytes(4, "big")
                )

                # Store encrypted data
                destination.write(encrypted_chunk)

                chunk_index += 1

    print("File encryption completed.")
