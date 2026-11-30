import json, time, base64
from crypto_utils import (
    load_private_key,
    load_public_key,
    generate_fingerprint,
    canonical_record,
    canonical_response,
    sign_record,
)

from getpass import getpass
from client import create_query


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

if __name__ == "__main__":
    records = load_records()

    password = getpass("Enter private key password: ").encode("utf-8")
    
    try:
        private_key = load_private_key(password)
    except ValueError:
        print("Error: Unable to decrypt private key.")
        exit(1)

    public_key = load_public_key()

    query = create_query("example.com", "A")

    response = handle_query(query, records, private_key, public_key)

    print("DNS response:")
    print(json.dumps(response, indent=4))

