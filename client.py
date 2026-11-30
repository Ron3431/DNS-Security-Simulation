import uuid
import secrets
import json

def create_query(name, record_type):
    query = {
        "type": "DNS_QUERY",
        "transaction_id": uuid.uuid4().hex,
        "name": name,
        "record_type": record_type,
        "nonce": secrets.token_hex(16)
    }
    return query

if __name__ == "__main__":
    query = create_query("example.com", "A")
    print("DNS query created successfully.")
    print(json.dumps(query, indent=4))

    
