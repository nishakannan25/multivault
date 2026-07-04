# Multilayer Vault with Multi-Layer Encryption

This repository contains the complete implementation for the "Multilayer Vault with Multi-Layer Encryption" cybersecurity capstone project.

## Architecture

The system utilizes three dynamically integrated modules logic flows that implement Zero-Knowledge architectures, specifically isolating credentials:

1. **Module 1: Dynamic Key Derivation** (`module1_kdf.py`)
   Derives secure 32-byte encryption keys mathematically using PBKDF2 (SHA-512) and a randomized cryptographic salt.
   
2. **Module 2: Secure Credential Encryption** (`module2_encryption.py`)
   Encrypts all passwords firmly employing strictly Authenticated Encryption (**XChaCha20-Poly1305**). To protect derived metadata, the master key is divided using algorithms utilizing **Shamir Secret Sharing** (2-of-3 threshold constraint) avoiding single locations holding total encryption keys.
   
3. **Module 3: Secure Vault Storage** (`module3_storage.py`)
   Simulates partitioned storage boundaries saving meaningless ciphertexts separated practically from generated thresholds. No unencrypted credential logic reaches this data boundary schema.

## Installation

You must install `pycryptodome` for the backend crypto toolkit which naturally handles XChaCha20 and Shamir's Secret algorithm natively implementations.

```bash
pip install -r requirements.txt
```

## Running the Application

This is built as a command-line interface application.

```bash
python main.py
```
