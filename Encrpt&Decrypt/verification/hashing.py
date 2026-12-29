
import hashlib


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as file:
            while True:
                chunk = file.read(4 * 1024 * 1024)

                if not chunk:
                    break

                sha256.update(chunk)

        return sha256.hexdigest()

    except FileNotFoundError:
        print("Error: File not found.")
        return None

    except PermissionError:
        print("Error: Permission denied.")
        return None


if __name__ == "__main__":
    file_path = input("Enter file path: ")

    result = calculate_sha256(file_path)

    if result:
        print("\nSHA-256 Hash:")
        print(result)
