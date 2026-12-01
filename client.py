import uuid, secrets, json, socket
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

if __name__ == "__main__":
    name = input("Enter domain name: ").strip().lower()
    record_type = input("Enter record type: ").strip().upper()

    query = create_query(name, record_type)

    try:
        response = connect_to_server(query)
        print("Received DNS response (Not verified)")
        print(json.dumps(response, indent=4))

    except (OSError, ValueError):
        print("Error communicating with DNS server.")


