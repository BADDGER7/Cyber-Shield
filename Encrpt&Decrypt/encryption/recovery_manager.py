
import os
import secrets
import keyring

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


RECOVERY_AAD = b"CYBERSHIELD|FEK|RECOVERY|v2"

# Windows Credential Manager identifiers
KEYRING_SERVICE = "CyberShield"
KEYRING_USERNAME = "MasterRecoveryKey"

SETUP_FOLDER = "config"
SETUP_FILE = os.path.join(
    SETUP_FOLDER,
    "recovery_setup.dat"
)


def generate_master_recovery_key():
    """Generate a random 256-bit Master Recovery Key."""
    return secrets.token_bytes(32).hex()


def validate_master_recovery_key(recovery_key):
    """Validate an MRK and return its 32-byte value."""

    if not isinstance(recovery_key, str):
        raise ValueError("Recovery key must be text.")

    try:
        key_bytes = bytes.fromhex(recovery_key.strip())
    except ValueError as error:
        raise ValueError(
            "Invalid recovery key format."
        ) from error

    if len(key_bytes) != 32:
        raise ValueError(
            "Recovery key must be exactly 256 bits."
        )

    return key_bytes


def is_recovery_setup_complete():
    """Check whether first-time setup has been completed."""
    return os.path.isfile(SETUP_FILE)


def store_master_recovery_key(recovery_key):
    """
    Store the MRK in the operating system credential store.
    The plaintext key is not written to a normal project file.
    """

    validate_master_recovery_key(recovery_key)

    keyring.set_password(
        KEYRING_SERVICE,
        KEYRING_USERNAME,
        recovery_key.strip()
    )


def get_stored_master_recovery_key():
    """
    Retrieve the MRK silently from the operating system credential store.
    """

    recovery_key = keyring.get_password(
        KEYRING_SERVICE,
        KEYRING_USERNAME
    )

    if recovery_key is None:
        raise RuntimeError(
            "Master Recovery Key was not found in Windows Credential "
            "Manager. Do not generate a replacement key. "
            "Restore the original key or complete the migration process."
        )

    validate_master_recovery_key(recovery_key)

    return recovery_key.strip()


def initialize_new_recovery_setup(recovery_key):
    """
    Store a newly generated MRK and create the setup marker.

    This function must only be called during confirmed first-time setup.
    """

    if is_recovery_setup_complete():
        raise FileExistsError(
            "Recovery setup already exists."
        )

    if os.path.exists(SETUP_FOLDER):
        raise RuntimeError(
            "The config folder already exists. "
            "Refusing to create a replacement recovery key."
        )

    validate_master_recovery_key(recovery_key)

    os.makedirs(SETUP_FOLDER, exist_ok=False)

    try:
        store_master_recovery_key(recovery_key)

        with open(
            SETUP_FILE,
            "x",
            encoding="utf-8"
        ) as file:
            file.write("CYBERSHIELD_RECOVERY_SETUP_V2")

    except Exception:
        # Do not silently leave a partial setup.
        try:
            keyring.delete_password(
                KEYRING_SERVICE,
                KEYRING_USERNAME
            )
        except keyring.errors.PasswordDeleteError:
            pass

        raise


def wrap_fek_with_recovery_key(fek, recovery_key):
    """Protect the FEK using the Master Recovery Key."""

    if not isinstance(fek, bytes) or len(fek) != 32:
        raise ValueError("FEK must be exactly 32 bytes.")

    mrk = validate_master_recovery_key(recovery_key)

    nonce = secrets.token_bytes(12)

    wrapped_fek = AESGCM(mrk).encrypt(
        nonce,
        fek,
        RECOVERY_AAD
    )

    return nonce, wrapped_fek


def unwrap_fek_with_recovery_key(
    nonce,
    wrapped_fek,
    recovery_key
):
    """Recover the FEK using the Master Recovery Key."""

    if not isinstance(nonce, bytes) or len(nonce) != 12:
        raise ValueError("Invalid recovery nonce.")

    if not isinstance(wrapped_fek, bytes) or len(wrapped_fek) != 48:
        raise ValueError("Invalid wrapped FEK.")

    mrk = validate_master_recovery_key(recovery_key)

    return AESGCM(mrk).decrypt(
        nonce,
        wrapped_fek,
        RECOVERY_AAD
    )
