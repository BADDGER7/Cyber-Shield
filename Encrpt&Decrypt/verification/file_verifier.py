from verification.hashing import calculate_sha256


def verify_encrypted_file(file_path, expected_hash):

    actual_hash = calculate_sha256(file_path)

    if actual_hash is None:
        return False

    if actual_hash == expected_hash:
        print("Encrypted file integrity: VERIFIED")
        return True

    print("Encrypted file integrity: FAILED")
    return False