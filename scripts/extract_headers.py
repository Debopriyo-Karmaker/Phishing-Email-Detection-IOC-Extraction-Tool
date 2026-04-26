import email
from email import policy

def extract_headers(eml_file):
    with open(eml_file, 'rb') as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    headers = {}
    for k, v in msg.items():
        headers[k] = v

    return headers
