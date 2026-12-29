from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def decrypt_file(input_path, output_path, fek):

    aes = AESGCM(fek)

    with open(input_path, "rb") as source:
        with open(output_path, "wb") as destination:

            # Read and verify file header
            header = source.read(8)

            if header != b"CSHIELD1":
                raise ValueError("Invalid Cyber Shield file.")

            chunk_index = 0

            while True:

                # Read nonce
                nonce = source.read(12)

                if not nonce:
                    break

                if len(nonce) != 12:
                    raise ValueError("Invalid encrypted file format.")

                # Read encrypted chunk length
                length_data = source.read(4)

                if len(length_data) != 4:
                    raise ValueError("Invalid encrypted file format.")

                encrypted_length = int.from_bytes(length_data, "big")

                if encrypted_length < 16 or encrypted_length > 4 * 1024 * 1024 + 16:
                    raise ValueError("Invalid chunk length.")

                # Read encrypted data
                encrypted_chunk = source.read(encrypted_length)

                if len(encrypted_chunk) != encrypted_length:
                    raise ValueError("Incomplete encrypted chunk.")

                # Recreate the same AAD used during encryption
                aad = b"CSHIELD1" + chunk_index.to_bytes(8, "big")

                # Decrypt and authenticate
                decrypted_chunk = aes.decrypt(
                    nonce,
                    encrypted_chunk,
                    aad
                )

                destination.write(decrypted_chunk)

                chunk_index += 1

    print("File decryption completed.")