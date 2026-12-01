"""
This module contains functions to generate cryptographic keys for DNS security simulation.
Usage: python generate_keys.py

"""

from getpass import getpass
from pathlib import Path

from crypto_utils import (generate_keypair, save_keypair, generate_fingerprint)

def main():

    #Just in case keys already exists and prevents overwriting them
    if Path("server_private.pem").exists() or Path("server_public.pem").exists():
        print("Server key pair already exists.")
        print("Skipping key generation.")
        return

    #Enter password for the private key
    password = getpass("Enter a private key password: ")
    confirmation = getpass("Confirm the private key password: ")

    if not password or password != confirmation:
        print("Passwords do not match or are empty.")
        return

    #Generate and save RSA keys
    private_key, public_key = generate_keypair()
    save_keypair(private_key, public_key, password.encode("utf-8"))

    print("RSA key pair generated successfully.")
    print("Private key: server_private.pem")
    print("Public key: server_public.pem")
    print("Public key fingerprint:", generate_fingerprint(public_key))

if __name__ == "__main__":
    main()