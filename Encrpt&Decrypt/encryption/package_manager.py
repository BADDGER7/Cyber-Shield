
import json
import base64
import struct
import shutil
import re

MAGIC = b"CSHPKG01"
MAX_METADATA_SIZE = 1024 * 1024


def create_metadata_bytes(metadata):
    """Convert metadata into consistent canonical JSON bytes."""
    return json.dumps(
        metadata,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")


def create_package(
    encrypted_file,
    package_path,
    salt,
    wrap_nonce,
    wrapped_fek,
    original_hash,
    encrypted_hash,
    private_key,
    recovery_nonce=None,
    recovery_wrapped_fek=None
):
    """
    Create a signed CyberShield package.

    Version 1: Password-based FEK protection.
    Version 2: Password and Master Recovery Key FEK protection.
    """

    if (recovery_nonce is None) != (recovery_wrapped_fek is None):
        raise ValueError("Both recovery fields must be provided together.")

    version = 2 if recovery_nonce is not None else 1

    metadata = {
        "version": version,
        "salt": base64.b64encode(salt).decode("utf-8"),
        "wrap_nonce": base64.b64encode(wrap_nonce).decode("utf-8"),
        "wrapped_fek": base64.b64encode(wrapped_fek).decode("utf-8"),
        "original_hash": original_hash,
        "encrypted_hash": encrypted_hash
    }

    if version == 2:
        metadata["recovery_nonce"] = base64.b64encode(
            recovery_nonce
        ).decode("utf-8")

        metadata["recovery_wrapped_fek"] = base64.b64encode(
            recovery_wrapped_fek
        ).decode("utf-8")

    # Sign all metadata, including recovery fields in version 2.
    metadata_bytes = create_metadata_bytes(metadata)
    signature = private_key.sign(metadata_bytes)

    metadata["signature"] = base64.b64encode(
        signature
    ).decode("utf-8")

    final_metadata = create_metadata_bytes(metadata)

    if len(final_metadata) > MAX_METADATA_SIZE:
        raise ValueError("Package metadata is too large.")

    with open(package_path, "wb") as package:
        package.write(MAGIC)
        package.write(struct.pack(">I", len(final_metadata)))
        package.write(final_metadata)

        with open(encrypted_file, "rb") as source:
            shutil.copyfileobj(source, package)

    print(
        f"Signed CyberShield package v{version} created:",
        package_path
    )


def read_package(package_path):
    """Read package metadata and return the open payload stream."""

    package = open(package_path, "rb")

    try:
        magic = package.read(8)

        if magic != MAGIC:
            raise ValueError("Invalid CyberShield package.")

        length_data = package.read(4)

        if len(length_data) != 4:
            raise ValueError("Invalid metadata length.")

        metadata_length = struct.unpack(">I", length_data)[0]

        if metadata_length == 0 or metadata_length > MAX_METADATA_SIZE:
            raise ValueError("Invalid metadata size.")

        metadata_bytes = package.read(metadata_length)

        if len(metadata_bytes) != metadata_length:
            raise ValueError("Incomplete package metadata.")

        try:
            metadata = json.loads(metadata_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("Invalid package metadata.") from error

        if not isinstance(metadata, dict):
            raise ValueError("Metadata must be a JSON object.")

        return metadata, package

    except Exception:
        package.close()
        raise


def validate_metadata(metadata):
    """Validate version 1 and version 2 package metadata."""

    if not isinstance(metadata, dict):
        raise ValueError("Invalid metadata format.")

    version = metadata.get("version")

    if type(version) is not int or version not in (1, 2):
        raise ValueError("Unsupported package version.")

    common_fields = {
        "version",
        "salt",
        "wrap_nonce",
        "wrapped_fek",
        "original_hash",
        "encrypted_hash",
        "signature"
    }

    recovery_fields = {
        "recovery_nonce",
        "recovery_wrapped_fek"
    }

    required_fields = common_fields

    if version == 2:
        required_fields = common_fields | recovery_fields

    if set(metadata.keys()) != required_fields:
        raise ValueError("Missing or unexpected metadata fields.")

    # Validate Base64 fields.
    try:
        salt = base64.b64decode(metadata["salt"], validate=True)
        nonce = base64.b64decode(metadata["wrap_nonce"], validate=True)
        wrapped_fek = base64.b64decode(
            metadata["wrapped_fek"], validate=True
        )
        signature = base64.b64decode(
            metadata["signature"], validate=True
        )

        if version == 2:
            recovery_nonce = base64.b64decode(
                metadata["recovery_nonce"], validate=True
            )
            recovery_wrapped_fek = base64.b64decode(
                metadata["recovery_wrapped_fek"], validate=True
            )

    except Exception as error:
        raise ValueError("Invalid encoded metadata.") from error

    # Validate binary lengths.
    if len(salt) != 16:
        raise ValueError("Invalid salt length.")

    if len(nonce) != 12:
        raise ValueError("Invalid wrapping nonce length.")

    if len(wrapped_fek) != 48:
        raise ValueError("Invalid wrapped FEK length.")

    if len(signature) != 64:
        raise ValueError("Invalid signature length.")

    if version == 2:
        if len(recovery_nonce) != 12:
            raise ValueError("Invalid recovery nonce length.")

        if len(recovery_wrapped_fek) != 48:
            raise ValueError("Invalid recovery wrapped FEK length.")

    # Validate SHA-256 hashes.
    for field in ("original_hash", "encrypted_hash"):
        value = metadata[field]

        if not isinstance(value, str):
            raise ValueError("Invalid hash format.")

        if not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("Invalid SHA-256 hash.")

    return True
