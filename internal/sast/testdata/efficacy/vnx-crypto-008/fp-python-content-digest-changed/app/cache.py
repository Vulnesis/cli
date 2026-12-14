import hashlib


def refresh(path, previous_digest):
    with open(path, "rb") as fh:
        new_digest = hashlib.sha256(fh.read()).hexdigest()
    if new_digest == previous_digest:
        return None
    return new_digest
