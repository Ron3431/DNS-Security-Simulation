"""
    This module handles DNS queries and generates digitally signed DNS responses.
    Usage: python server.py
    
"""
import json, time, base64, socket
from crypto_utils import (
    load_private_key,
    load_public_key,
    generate_fingerprint,
    canonical_record,
    canonical_response,
    sign_record,
)
from network_utils import encode_message, receive_message

from getpass import getpass

HOST = "127.0.0.1"
PORT = 5050

def load_records():
    with open("records.json", "r") as f:
        records = json.load(f)

    return records

def lookup_record(records, name, record_type):
    if name not in records:
        return None

    if record_type not in records[name]:
        return None

    return records[name][record_type]

def create_response(query, address, private_key, public_key):
    inception = int(time.time())

    response = {
        "type": "DNS_RESPONSE",
        "transaction_id": query["transaction_id"],
        "name": query["name"],
        "record_type": query["record_type"],
        "address": address,
        "nonce": query["nonce"],
        "ttl": 300,
        "key_id": generate_fingerprint(public_key),
        "inception": inception,
        "expiration": inception + 300,
        "status": "SUCCESS"
    }

    record = canonical_response(response)
    signature = sign_record(record, private_key)

    response["signature"] = base64.b64encode(signature).decode("utf-8")

    return response

def create_error_response(query, status, message):
    return {
        "type": "DNS_RESPONSE",
        "transaction_id": query["transaction_id"],
        "name": query["name"],
        "record_type": query["record_type"],
        "nonce": query["nonce"],
        "status": status,
        "message": message
    }

def handle_query(query, records, private_key, public_key):
    name = query["name"]
    record_type = query["record_type"]

    if name not in records:
        return create_error_response(query, "DOMAIN_NOT_FOUND", "The requested domain does not exist.")

    address = lookup_record(records, name, record_type)

    if address is None:
        return create_error_response(query, "UNSUPPORTED_RECORD_TYPE", "The requested record type is unavailable.")
    
    return create_response(query, address, private_key, public_key)

def start_server(records, private_key, public_key):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((HOST, PORT))
        server_socket.listen()

        print(f"DNS server listening on {HOST}:{PORT}")

        while True:
            connection, address = server_socket.accept()

            with connection:
                connection.settimeout(5)
                print(f"Client connected: {address}")

                try:
                    query = receive_message(connection)

                    print("Received DNS query:")
                    print(json.dumps(query, indent=4))

                    response = handle_query(query, load_records(), private_key, public_key)
                    connection.sendall(encode_message(response))
                    print("DNS response sent.")

                except (OSError, ValueError, KeyError, TypeError):
                    print("Error handling client request.")


if __name__ == "__main__":
    records = load_records()

    password = getpass("Enter private key password: ").encode("utf-8")

    try:
        private_key = load_private_key(password)
        public_key = load_public_key()
    except (ValueError, OSError):
        print("Error: Unable to load server keys.")
        exit(1)

    start_server(records, private_key, public_key)

