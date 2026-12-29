"""Initial File Scan / Read Content and Metadata / Generate SHA-256."""
import fnmatch
import hashlib
import os
import stat

CHUNK = 1024 * 1024


def sha256_file(path):
    """Hash in chunks so multi-GB files don't fill memory."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot(path):
    """Return the file's current state, or None if there is no regular file there.

    Symlinks are not followed: swapping a protected file for a link shows as a deletion.
    A file that exists but can't be read gets sha256=None (it is NOT "deleted").
    """
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    try:
        digest = sha256_file(path)
    except FileNotFoundError:
        return None
    except OSError:
        digest = None
    return {
        "sha256": digest,
        "size": st.st_size,
        "mtime": st.st_mtime,
        "mode": stat.S_IMODE(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid,
        # stored as text: Windows file IDs can exceed MongoDB's 64-bit integers
        "file_id": f"{st.st_dev}:{st.st_ino}",
    }


def is_excluded(path, root, patterns):
    rel = os.path.relpath(path, root)
    if rel == ".":
        return False
    return any(fnmatch.fnmatch(part, pat) for part in rel.split(os.sep) for pat in patterns)


def is_under(path, root):
    return path == root or path.startswith(os.path.join(root, ""))


def walk(root, patterns):
    """Yield every regular file under a protected file or folder."""
    if os.path.isfile(root):
        yield root
        return
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if not is_excluded(os.path.join(folder, d), root, patterns)]
        for name in files:
            path = os.path.join(folder, name)
            if not is_excluded(path, root, patterns) and not os.path.islink(path):
                yield path
