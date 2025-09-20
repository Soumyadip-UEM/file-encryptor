# File Encryptor

A Python project to securely encrypt and decrypt files using AES-GCM and password-based key derivation (PBKDF2).

## Features
- Encrypt files with a password
- Decrypt files with the correct password
- Uses AES-GCM for authenticated encryption
- PBKDF2 for secure key derivation

## Usage

```bash
python file_encryptor.py enc input.txt encrypted.bin
python file_encryptor.py dec encrypted.bin decrypted.txt