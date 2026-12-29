
import os
import base64
import hashlib
import tempfile

from encryption.package_manager import (
    read_package,
    create_metadata_bytes,
    validate_metadata
)

from encryption.key_manager import (
    derive_kek,
    unwrap_fek
)

from encryption.recovery_manager import (
    unwrap_fek_with_recovery_key
)

from encryption.decryptor import decrypt_file
from verification.hashing import calculate_sha256
from verification.signature import verify_signature
from verification.signature_manager import load_public_key


CHUNK_SIZE = 4 * 1024 * 1024


def receive_file(package_path, password=None, recovery_key=None):

    if not os.path.isfile(package_path):
        raise FileNotFoundError("Selected package does not exist.")

    if not package_path.lower().endswith(".cshield"):
        raise ValueError("Please select a valid .cshield package.")

    # Exactly one decryption method must be selected.
    if bool(password) == bool(recovery_key):
        raise ValueError(
            "Choose either password decryption or Master Recovery Key decryption."
        )

    temp_encrypted = None
    temp_decrypted = None
    package_stream = None

    try:
        # STEP 1: Read and validate package metadata.
        metadata, package_stream = read_package(package_path)
        validate_metadata(metadata)
        print("Package metadata: VALID")

        # STEP 2: Extract signature.
        signature = base64.b64decode(
            metadata.pop("signature"),
            validate=True
        )

        # STEP 3: Verify digital signature.
        public_key = load_public_key()
        metadata_bytes = create_metadata_bytes(metadata)

        if not verify_signature(
            public_key,
            metadata_bytes,
            signature
        ):
            raise ValueError("Digital signature verification failed.")

        print("Digital signature: VERIFIED")

        # STEP 4: Create temporary files.
        package_directory = os.path.dirname(
            os.path.abspath(package_path)
        )

        with tempfile.NamedTemporaryFile(
            suffix=".temp",
            dir=package_directory,
            delete=False
        ) as temp:
            temp_encrypted = temp.name

        with tempfile.NamedTemporaryFile(
            suffix=".restored.tmp",
            dir=package_directory,
            delete=False
        ) as temp:
            temp_decrypted = temp.name

        # STEP 5: Copy encrypted payload and verify its hash.
        encrypted_hasher = hashlib.sha256()

        with open(temp_encrypted, "wb") as temp_file:
            while True:
                chunk = package_stream.read(CHUNK_SIZE)

                if not chunk:
                    break

                encrypted_hasher.update(chunk)
                temp_file.write(chunk)

        if encrypted_hasher.hexdigest() != metadata["encrypted_hash"]:
            raise ValueError("Encrypted file integrity failed.")

        print("Encrypted file integrity: VERIFIED")

        # STEP 6: Recover the File Encryption Key (FEK).
        if recovery_key is not None:

            # Recovery fields exist only in v2 packages.
            if (
                "recovery_nonce" not in metadata
                or "recovery_wrapped_fek" not in metadata
            ):
                raise ValueError(
                    "This package does not contain Master Recovery Key data. "
                    "It may be an older v1 package."
                )

            recovery_nonce = base64.b64decode(
                metadata["recovery_nonce"],
                validate=True
            )

            recovery_wrapped_fek = base64.b64decode(
                metadata["recovery_wrapped_fek"],
                validate=True
            )

            fek = unwrap_fek_with_recovery_key(
                recovery_nonce,
                recovery_wrapped_fek,
                recovery_key
            )

            print("FEK recovered using Master Recovery Key.")

        else:
            salt = base64.b64decode(
                metadata["salt"],
                validate=True
            )

            wrap_nonce = base64.b64decode(
                metadata["wrap_nonce"],
                validate=True
            )

            wrapped_fek = base64.b64decode(
                metadata["wrapped_fek"],
                validate=True
            )

            kek = derive_kek(password, salt)

            fek = unwrap_fek(
                wrap_nonce,
                wrapped_fek,
                kek
            )

            print("FEK recovered using password.")

        # STEP 7: Decrypt payload.
        decrypt_file(
            temp_encrypted,
            temp_decrypted,
            fek
        )

        # STEP 8: Verify restored file.
        restored_hash = calculate_sha256(temp_decrypted)

        if restored_hash != metadata["original_hash"]:
            raise ValueError("Original file integrity failed.")

        print("Original file integrity: VERIFIED")

        # STEP 9: Determine output path.
        original_path = package_path[:-len(".cshield")]
        name, extension = os.path.splitext(original_path)
        output_file = name + "_restored" + extension

        if os.path.exists(output_file):
            raise FileExistsError(
                f"Output file already exists: {output_file}"
            )

        os.rename(temp_decrypted, output_file)
        temp_decrypted = None

        print("Restored file:", output_file)
        return output_file

    finally:
        if package_stream is not None:
            package_stream.close()

        for temp_path in (temp_encrypted, temp_decrypted):
            if temp_path and os.path.exists(temp_path):
                os.remove(temp_path)


if __name__ == "__main__":
    print("This module is designed to be called by the GUI.")
