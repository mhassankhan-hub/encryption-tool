# File Encryption & Decryption Tool

A secure file encryption/decryption tool built with Python using industry-standard cryptographic algorithms.

## About The Project

This tool allows users to encrypt any file type using AES-128 symmetric encryption. Files become completely unreadable without the correct password. The decryption feature automatically displays the recovered content.

## Features

- Single file encryption and decryption
- Batch encryption (multiple files at once)
- Auto-display of decrypted content
- Strong password generator
- Metadata storage for tracking
- Error logging for security auditing
- Support for all file types (text, images, PDFs, documents)

## Algorithms Used

| Algorithm | Purpose |
|-----------|---------|
| AES-128-CBC | File encryption/decryption |
| HMAC-SHA256 | Data integrity verification |
| PBKDF2 | Key derivation from password |
| SHA-256 | Hashing function |

## Technologies

- Python 3
- Cryptography Library (Fernet)
- PBKDF2 with 100,000 iterations
- 16-byte random salt generation

## Requirements

- Python 3.7 or higher
- cryptography library

## Installation
pip install -r requirements.txt

## Usage
python main.py

## Author

Muhammad Hassan Khan - Cybersecurity Student
