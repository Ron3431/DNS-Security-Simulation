"""
    This module provides tests for DNS response validation using in-use cryptographic keys and fingerprints.
    Usage: python test_validation.py
"""

from crypto_utils import (
    generate_keypair,
    generate_fingerprint
)

from client import create_query, validate_response
from server import create_response

private_key, public_key = generate_keypair()
fingerprint = generate_fingerprint(public_key)
query = create_query("example.com", "A")


#Test 1 - Valid DNS response
response = create_response(query, "192.168.1.10", private_key, public_key)

is_valid = validate_response(query, response, public_key, fingerprint)
print("Test 1 - Valid DNS response:", is_valid)
assert is_valid is True

#Test 2 - Missing signature in the response
invalid_response = response.copy()
del invalid_response["signature"]

is_valid = validate_response(query, invalid_response, public_key, fingerprint)
print("Test 2 - Missing signature:", is_valid)
assert is_valid is False

#Test 3 - Missing address in field
invalid_response = response.copy()
del invalid_response["address"]

is_valid = validate_response(query, invalid_response, public_key, fingerprint)
print("Test 3 - Missing address:", is_valid)
assert is_valid is False

#Test 4 - Invalid response format
invalid_response =[]

is_valid = validate_response(query, invalid_response, public_key, fingerprint)
print("Test 4 - Invalid response format:", is_valid)
assert is_valid is False

#Test 5 - Unsuccessful DNS lookup
invalid_response = {
    "type": "DNS_RESPONSE", 
    "transaction_id": query["transaction_id"],
    "name": query["name"],
    "record_type": query["record_type"],
    "nonce": query["nonce"],
    "status": "DOMAIN_NOT_FOUND"}

is_valid = validate_response(query, invalid_response, public_key, fingerprint)
print("Test 5 - Unsuccessful DNS lookup:", is_valid)
assert is_valid is False

#Test 6 - Missing key identifier 
invalid_response = response.copy()
del invalid_response["key_id"]

is_valid = validate_response(query, invalid_response, public_key, fingerprint)
print("Test 6 - Missing key identifier:", is_valid)
assert is_valid is False

#Test 7 - Missing expiration time
invalid_response = response.copy()
del invalid_response["expiration"]

is_valid = validate_response(query, invalid_response, public_key, fingerprint)
print("Test 7 - Missing expiration time:", is_valid)
assert is_valid is False

#Test 8 - Missing transaction ID
invalid_response = response.copy()
del invalid_response["transaction_id"]

is_valid = validate_response(query, invalid_response, public_key, fingerprint)
print("Test 8 - Missing transaction ID:", is_valid)
assert is_valid is False

print("\nAll response validation tests passed.")