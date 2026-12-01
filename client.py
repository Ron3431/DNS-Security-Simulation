"""
    This module sends DNS queries to the server and validates the digitally signed DNS responses before accepting IP addresses.
    Usage: python client.py
    
"""

import uuid, secrets, json, socket, time, base64, ipaddress
from crypto_utils import (
    load_public_key,
    generate_fingerprint,
    canonical_response,
    verify_signature
)

from network_utils import encode_message, receive_message


HOST = "127.0.0.1"
PORT = 5050

def create_query(name, record_type):
    query = {
        "type": "DNS_QUERY",
        "transaction_id": uuid.uuid4().hex,
        "name": name,
        "record_type": record_type,
        "nonce": secrets.token_hex(16)
    }
    return query

def connect_to_server(query):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
        client_socket.settimeout(5)
        client_socket.connect((HOST, PORT))

        print(f"Connected to DNS server at {HOST}:{PORT}")

        client_socket.sendall(encode_message(query))
        response = receive_message(client_socket)
        return response

def validate_response_fields(query, response):

    if not isinstance(response, dict):
        return False
    
    if response.get("type") != "DNS_RESPONSE":
        return False
    
    for field in ("transaction_id", "name", "record_type", "nonce"):
        if response.get(field) != query[field]:
            print(f"Validation failed: {field} mismatch.")
            return False
        
    return True

def validate_validity_period(response):
    current_time = int(time.time())

    inception = response.get("inception")
    expiration = response.get("expiration")

    if type(inception) is not int or type(expiration) is not int:
        print("Validation failed: Invalid timestamps.")
        return False

    if not inception <= current_time <= expiration:
        print("Validation failed: Outside signature validity period.")
        return False

    return True

def validate_response_signature(response, trusted_public_key, trusted_fingerprint):
    if response.get("key_id") != trusted_fingerprint:
        print("Validation failed: Untrusted key identifier.")
        return False

    try:
        signature = base64.b64decode(response["signature"], validate=True)
        record = canonical_response(response)

        return verify_signature(record, signature, trusted_public_key)

    except (ValueError, KeyError, TypeError):
        print("Validation failed: Invalid signature data.")
        return False

def validate_response(query, response, trusted_public_key, trusted_fingerprint):
    if not validate_response_fields(query, response):
        return False

    if response.get("status") != "SUCCESS":
        print("DNS lookup unsuccessful.")
        return False

    if not validate_validity_period(response):
        return False

    if not validate_response_signature(response, trusted_public_key, trusted_fingerprint):
        print("Validation failed: Invalid digital signature.")
        return False

    try:
        ipaddress.IPv4Address(response["address"])
    except (ValueError, KeyError, TypeError):
        print("Validation failed: Invalid IPv4 address.")
        return False

    return True

if __name__ == "__main__":

    try:
        trusted_public_key = load_public_key()
        trusted_fingerprint = generate_fingerprint(trusted_public_key)

        print("Trusted public key loaded successfully.")
        print("Trusted fingerprint:", trusted_fingerprint)

    except (OSError, ValueError):
        print("Error: Unable to load trusted public key.")
        raise SystemExit(1)
    
    name = input("Enter domain name: ").strip().lower()
    record_type = input("Enter record type: ").strip().upper()

    query = create_query(name, record_type)

    try:
        response = connect_to_server(query)

        is_valid = validate_response(query, response, trusted_public_key, trusted_fingerprint)

        if is_valid:
            print("All security checks passed.")
            print("Received DNS response (Verified)")
            print("Domain:", response["name"])
            print("Verified IP address:", response["address"])

        else:
            print("DNS response rejected. No trusted IP address returned.")

    except (OSError, ValueError):
        print("Error communicating with DNS server.")


