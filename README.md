# DNS Security Simulation

**Author:** Aaron Rodriguez
**Course:** CSC 154 - Computer Systems Attacks and Countermeasures
**Language:** Python

## Project Overview

This project demonstrates how cryptographic techniques can be used to
to secure DNS responses in a client-server environment.

The server maintains a local data of DNS records and generates digitally signed response to client queries.
The client validates the authenticity, integrity, and validity of each response before accepting the return IP address.

This application uses TCP sockets for communication and JSON for message formatting. The focus of this assignment is to 
demonstrate the fundamental concepts of DNSSEC. 

## Security Features

-   2048-bit RSA public and private key generation.
-   SHA256 hashing
-   RSA digital signatures for authenticity and integrity
-   Password-encrypted private keys using PEM files
-   Public key identification using SHA-256 fingerprints.
-   Transaction ID and nonce validation.
-   Response inception and expiration time validation
-   DNS response validation
-   Isolated cryptographic and response validation tests


## Project Structure

| File | Description |
|------|-------------|
| `server.py` | Handles DNS queries and generates signed responses. |
| `client.py` | Sends queries and validates DNS responses. |
| `crypto_utils.py` | Provides RSA key management, hashing, signing, and verification. |
| `network_utils.py` | Handles TCP communication and JSON message framing. |
| `generate_keys.py` | Generates password-protected RSA key files. |
| `records.json` | Contains the local DNS record database. |
| `test_crypto.py` | Tests cryptographic operations and signature verification. |
| `test_validation.py` | Tests client-side response validation. |
| `requirements.txt` | Lists Python package dependencies. |
| `.gitignore` | Prevents sensitive and unnecessary files from being tracked. |
| `README.md` | Provides project documentation and execution instructions. |

## Prerequisites

- Python 3.13
- Python package installer (pip)
- Git (optional, for cloning the repository)

## Installation

1. Clone or download the project repository.

2. Navigate to the project directory: 

    ```bash
    cd DNS-Security-Simulation
    ```

3. Create a Python virtual environment:

    ```bash
    python3 -m venv .venv
    ```

4. Activate the virtual environment

    macOS/Linux:

    ```bash
    source .venv/bin/activate
    ```

    Windows PowerShell:

    ```powershell
    .venv\Scripts\Activate.ps1
    ```
    
5. Install the required dependencies:

    ```bash
    python -m pip install -r requirements.txt
    ```

## RSA Key Generation

Before starting the application for the first time, generate
the server's RSA key pair:

```bash
python generate_keys.py
```

Enter and confirm a password when prompted.

The script generates two files:

- `server_private.pem` — Password-encrypted RSA private key.
- `server_public.pem` — RSA public key used by the client for verification.

The key generation script prevents accidental overwriting of existing
key files. Generated PEM files are excluded from the Git repository.

## Running the Server

Open a terminal in the project directory and activate the virtual
environment.

Run:

```bash
python server.py
```

Enter the password used during RSA key generation.

Expected output:

```text
Enter private key password:
DNS server listening on 127.0.0.1:5050
```

Keep this terminal running while using the client.
Press Ctrl+C in the server terminal to stop the application.

## Running the Client

Open a second terminal in the project directory and activate
the virtual environment.

Run:

```bash
python client.py
```

Enter a domain name and record type when prompted.

Example:

```text
Enter domain name: example.com
Enter record type: A
Connected to DNS server at 127.0.0.1:5050
All security checks passed.
Received DNS response (Verified)
Domain: example.com
Verified IP address: 192.168.1.10
```

The client displays a verified IP address only when all response
validation checks pass.

## Example DNS Queries

| Domain | Record Type | Expected Result |
|--------|-------------|-----------------|
| example.com | A | 192.168.1.10 |
| mail.example.com | A | 192.168.1.20 |
| unknown.example.com | A | Domain not found |
| example.com | AAAA | Unsupported record type |

## Testing

The project includes two test scripts that can be executed independently without starting the DNS server.

### Cryptographic Tests

```bash
python test_crypto.py
```

This script tests RSA key generation, key storage and loading,
public key fingerprints, digital signing, and signature verification.

| Test | Expected Result |
|------|-----------------|
| Valid signature | Accepted |
| Invalid signature | Rejected |
| Domain name mismatch | Rejected |
| IP address mismatch | Rejected |
| Incorrect public key | Rejected |
| Key identifier mismatch | Rejected |

### Response Validation Tests

```bash
python test_validation.py
```

| Test | Expected Result |
|------|-----------------|
| Valid DNS response | Accepted |
| Missing signature | Rejected |
| Missing address | Rejected |
| Invalid response format | Rejected |
| Unsuccessful DNS lookup | Rejected |
| Missing key identifier | Rejected |
| Missing expiration timestamp | Rejected |
| Missing transaction ID | Rejected |

All six cryptographic tests and eight response validation tests
passed during development.


## Limitations

- DNS records are stored locally in a static JSON file.
- This program currently supports IPv4 records.
- Digital signatures provide authenticity and integrity, but network messages are not encrypted.
- The client relies on a locally stored trusted public key instead of a hierarchical DNSSEC chain of trust. 
- This project is for educational demonstrations and not a complete implementation of the DNSSEC protocol

## Author

**Aaron Rodriguez**

CSC154 - Computer Systems Attack and Countermeasures
