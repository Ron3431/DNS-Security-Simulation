"""
    This module provides tests for cryptographic utilities including RSA key management, digital signatures, and DNS record canonicalization, using an isolated temporary directory for key storage.
    Usage: python test_crypto.py
    
"""

import tempfile, os
from getpass import getpass
from crypto_utils import (
    generate_keypair,
    save_keypair,
    load_private_key,
    load_public_key,
    generate_fingerprint,
    canonical_record,
    sign_record,
    verify_signature
)

def run_tests():
      private_key, public_key = generate_keypair()

      print("RSA keypair generated successfully.")
      print("Private key size:", private_key.key_size)
      print("Public key size:", public_key.key_size)

      password = getpass("Enter a private key password: ").encode("utf-8")

      save_keypair(private_key, public_key, password)

      print("RSA key pair saved successfully.")

      loaded_private_key = load_private_key(password)
      loaded_public_key = load_public_key()

      print("RSA key pair loaded successfully.")

      print("Public key matches:", public_key.public_numbers() == loaded_public_key.public_numbers())
      assert public_key.public_numbers() == loaded_public_key.public_numbers()

      print("Private key matches:", private_key.private_numbers() == loaded_private_key.private_numbers())
      assert private_key.private_numbers() == loaded_private_key.private_numbers()

      fingerprint = generate_fingerprint(public_key)
      loaded_fingerprint = generate_fingerprint(loaded_public_key)

      print("Public key fingerprint:", fingerprint)
      print("Fingerprint matches:", fingerprint == loaded_fingerprint)
      assert fingerprint == loaded_fingerprint

      record = canonical_record("example.com", "A", "192.168.1.10", fingerprint)

      print("Canonical DNS record:", record.decode("utf-8"))
      print("Record data type:", type(record))

      signature = sign_record(record, loaded_private_key)

      print("Digital signature generated successfully.")
      print("Signature size:", len(signature), "bytes")
      print("Signature data type:", type(signature))

      #Verify the digital signature
      is_valid = verify_signature(record, signature, loaded_public_key)
      print("Test 1 - Valid Signature:", is_valid)
      assert is_valid is True

      #Invalid signature test
      is_valid = verify_signature(record, b"", loaded_public_key)
      print("Test 2 - Invalid Signature:", is_valid)
      assert is_valid is False

      #Domain name mismatch test
      invalid_record = canonical_record("example.org", "A", "192.168.1.10", fingerprint)
      is_valid = verify_signature(invalid_record, signature, loaded_public_key)
      print("Test 3 - Domain Name Mismatch:", is_valid)
      assert is_valid is False

      #Address mismatch test
      invalid_record = canonical_record("example.com", "A", "192.168.1.20", fingerprint)
      is_valid = verify_signature(invalid_record, signature, loaded_public_key)
      print("Test 4 - Address Mismatch:", is_valid)
      assert is_valid is False

      #Incorrect Public Key test
      invalid_public_key = generate_keypair()[1]
      is_valid = verify_signature(record, signature, invalid_public_key)
      print("Test 5 - Incorrect Public Key:", is_valid)
      assert is_valid is False

      #Key Identifier mismatch test with modified record
      modified_record = canonical_record("example.com", "A", "192.168.1.10", "invalid_fingerprint")
      is_valid = verify_signature(modified_record, signature, loaded_public_key)
      print("Test 6 - Key Identifier Mismatch:", is_valid)
      assert is_valid is False

      print("\nAll cryptographic validation tests passed.")

if __name__ == "__main__":
      original_directoy = os.getcwd()

      with tempfile.TemporaryDirectory() as temp_dir:
            try:
                  os.chdir(temp_dir)
                  run_tests()
            finally:
                  os.chdir(original_directoy)