"""
    This module provides RSA key management, SHA-256 hashing, canonicalization, and digital signature utilities for DNS security.
"""

from cryptography.hazmat.primitives.asymmetric import rsa, padding, utils
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature 
import hashlib
import json

PSS = padding.PSS(
    mgf = padding.MGF1(hashes.SHA256()),
    salt_length = padding.PSS.MAX_LENGTH
)

def generate_keypair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    public_key = private_key.public_key()

    return private_key, public_key

def save_keypair(private_key, public_key, password):
    with open("server_private.pem", "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(password)
            )
        )

        with open("server_public.pem", "wb") as f:
            f.write(
                public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
            )
def load_private_key(password):
    with open("server_private.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=password
        )
    return private_key

def load_public_key():
    with open("server_public.pem", "rb") as f:
        public_key = serialization.load_pem_public_key(
            f.read()
        )
    return public_key

def generate_fingerprint(public_key):
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    fingerprint = hashlib.sha256(public_bytes).hexdigest()
    return fingerprint

def canonical_record(name, record_type, address, key_id):
    record = f"{name}|{record_type}|{address}|{key_id}"
    return record.encode("utf-8")

def canonical_response(response):
    fields = {
        key: value
        for key, value in response.items()
        if key != "signature"
    }

    return json.dumps(
        fields,
        sort_keys=True,
        separators=(',',":")
    ).encode("utf-8")

def sign_record(record, private_key):
    digest = hashlib.sha256(record).digest()
    signature = private_key.sign(
        digest,
        PSS,
        utils.Prehashed(hashes.SHA256())
    )
    return signature

def verify_signature(record, signature, public_key):
    digest = hashlib.sha256(record).digest()
    try:
        public_key.verify(
            signature,
            digest,
            PSS,
            utils.Prehashed(hashes.SHA256())
        )
        return True
    
    except InvalidSignature:
        return False