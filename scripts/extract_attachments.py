import hashlib

def hash_attachment(data):
    sha256 = hashlib.sha256(data).hexdigest()
    return sha256
