# Exercise 06: Secure Medical Document Exchange

## Description
A Python educational simulation in which Dr. Alice securely sends a fictional medical report to Dr. Bob. It demonstrates confidentiality, integrity, and sender authentication.

## Requirements
- Python 3
- `cryptography` package

Install:
```bash
python -m pip install cryptography
```

## Files
- `exercise06.py` — application source code
- `medical_report.txt` — fictional test document
- `README.md` — this guide

## Run
Keep the three files in the same folder, then run:
```bash
python exercise06.py
```
Enter separate passphrases of at least 8 characters for Alice's and Bob's private keys.

## Workflow
1. Generate RSA-2048 key pairs for Alice and Bob. Private keys are stored as passphrase-encrypted PEM files; public keys are stored separately.
2. Read the synthetic medical report.
3. Alice signs the original document with RSA-PSS and SHA-256.
4. Generate a fresh 256-bit AES key and 96-bit nonce; encrypt with AES-GCM.
5. Wrap the AES key with Bob's RSA public key using OAEP, MGF1, and SHA-256. Save nonce, ciphertext, wrapped key, and signature in a Base64 JSON package.
6. Bob unwraps the AES key and decrypts the document.
7. Verify Alice's signature with Alice's public key.
8. Test tampering: changed ciphertext fails AES-GCM authentication; changed recovered text fails signature verification.

## Generated at runtime
The program creates a `keys/` directory, `medical_package.json`, and `recovered_medical_report.txt`. These runtime files are not needed in the source submission. Never share private keys or passphrases.

## Security limitations
This is a classroom prototype, not suitable for real hospital deployment. In particular, Alice's public key must be authenticated through a trusted certificate or out-of-band fingerprint; simply trusting an unverified key file does not prove the sender's identity. Real deployment also requires secure key management, access controls, auditing, backups, operational safeguards, and professional security review. Use synthetic data only.
