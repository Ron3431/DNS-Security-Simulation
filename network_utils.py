"""
    This module provides utilities for encoding and receiving messages over a network socket with a fixed-size header via JSON message framing.
"""

import json, struct, socket

MAX_MESSAGE_SIZE = 65536

def encode_message(message):
    payload = json.dumps(message).encode("utf-8")
    header = struct.pack("!I", len(payload))

    return header + payload

def receive_exact(sock, size):
    data = bytearray()

    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Connection closed unexpectedly")

        data.extend(chunk)

    return bytes(data)

def receive_message(sock):
    header = receive_exact(sock, 4)
    size = struct.unpack("!I", header)[0]

    if not 0 < size <= MAX_MESSAGE_SIZE:
        raise ValueError("Invalid message size")

    payload = receive_exact(sock, size)
    return json.loads(payload.decode("utf-8"))


if __name__ == "__main__":
    message = {"status": "SUCCESS"}

    sender, receiver = socket.socketpair()

    with sender, receiver:
        sender.sendall(encode_message(message))

        decode_message = receive_message(receiver)

        print("Original message:", message)
        print("Received message:", decode_message)
        print("Message match:", message == decode_message)

        assert message == decode_message