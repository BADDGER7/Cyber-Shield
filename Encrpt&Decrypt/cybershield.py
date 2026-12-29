
import os
import tempfile

from encryption.key_manager import (
    generate_fek,
    generate_salt,
    derive_kek,
    wrap_fek
)

from encryption.recovery_manager import (
    get_stored_master_recovery_key,
    wrap_fek_with_recovery_key
)

from encryption.encryptor import encrypt_file
from encryption.package_manager import create_package
from verification.hashing import calculate_sha256
from verification.signature_manager import load_private_key


def run_cybershield(
    input_file,
    password,
    signing_password
):

    if not os.path.isfile(input_file):
        raise FileNotFoundError("Selected file does not exist.")

    if not password:
        raise ValueError("File encryption password is required.")

    encrypted_file = None

    try:
        # 1. Retrieve MRK automatically from Windows Credential Manager.
        recovery_key = get_stored_master_recovery_key()

        # 2. Load signing key.
        private_key = load_private_key(signing_password)

        # 3. Generate the File Encryption Key.
        fek = generate_fek()

        # 4. Protect FEK using the user's password.
        salt = generate_salt()
        kek = derive_kek(password, salt)

        wrap_nonce, wrapped_fek = wrap_fek(fek, kek)

        # 5. Protect the same FEK using the stored MRK.
        recovery_nonce, recovery_wrapped_fek = (
            wrap_fek_with_recovery_key(fek, recovery_key)
        )

        # 6. Hash the original file.
        original_hash = calculate_sha256(input_file)

        if original_hash is None:
            raise ValueError("Could not calculate original file hash.")

        # 7. Create temporary encrypted file.
        with tempfile.NamedTemporaryFile(
            suffix=".temp",
            dir=os.path.dirname(os.path.abspath(input_file)),
            delete=False
        ) as temp:
            encrypted_file = temp.name

        encrypt_file(input_file, encrypted_file, fek)

        # 8. Hash the encrypted file.
        encrypted_hash = calculate_sha256(encrypted_file)

        if encrypted_hash is None:
            raise ValueError("Could not calculate encrypted file hash.")

        # 9. Define output package.
        package_file = input_file + ".cshield"

        if os.path.exists(package_file):
            raise FileExistsError(
                f"Package already exists: {package_file}"
            )

        # 10. Create version 2 CyberShield package.
        create_package(
            encrypted_file,
            package_file,
            salt,
            wrap_nonce,
            wrapped_fek,
            original_hash,
            encrypted_hash,
            private_key,
            recovery_nonce,
            recovery_wrapped_fek
        )

        return package_file

    finally:
        # Remove temporary encrypted file.
        if encrypted_file and os.path.exists(encrypted_file):
            os.remove(encrypted_file)


if __name__ == "__main__":
    print("This module is designed to be called by the GUI.")
