import os, json, base64, getpass
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag, InvalidSignature

HERE = Path(__file__).resolve().parent
KEYS = HERE / "keys"
ALICE_PRIV, ALICE_PUB = KEYS / "alice_private.pem", KEYS / "alice_public.pem"
BOB_PRIV, BOB_PUB = KEYS / "bob_private.pem", KEYS / "bob_public.pem"
DOC = HERE / "medical_report.txt"
PACKAGE = HERE / "medical_package.json"

def secret(prompt):
    try:
        return getpass.getpass(prompt)
    except Exception:
        return input(prompt)

def enc(data):
    return base64.b64encode(data).decode("ascii")

def dec(value):
    return base64.b64decode(value.encode("ascii"))

def make_keys(label, priv_path, pub_path, password):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode())))
    pub_path.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    print(label, "RSA key pair generated successfully.")

def load_priv(path, password):
    return serialization.load_pem_private_key(path.read_bytes(), password=password.encode())

def load_pub(path):
    return serialization.load_pem_public_key(path.read_bytes())

def sign(data, key):
    return key.sign(data, padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256())

def verify(data, signature, key):
    try:
        key.verify(signature, data, padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256())
        return True
    except InvalidSignature:
        return False

def main():
    print("=== SECURE MEDICAL DOCUMENT EXCHANGE ===")
    if not DOC.is_file():
        print("medical_report.txt is missing. Put it beside this Python file.")
        return
    KEYS.mkdir(exist_ok=True)

    ap = secret("Set Dr. Alice private-key passphrase (8+ characters): ")
    bp = secret("Set Dr. Bob private-key passphrase (8+ characters): ")
    if len(ap) < 8 or len(bp) < 8:
        print("Both passphrases must contain at least 8 characters.")
        return

    make_keys("Dr. Alice", ALICE_PRIV, ALICE_PUB, ap)
    make_keys("Dr. Bob", BOB_PRIV, BOB_PUB, bp)

    document = DOC.read_bytes()
    print("[2] Original medical document loaded.")

    alice_private = load_priv(ALICE_PRIV, ap)
    bob_private = load_priv(BOB_PRIV, bp)
    alice_public = load_pub(ALICE_PUB)
    bob_public = load_pub(BOB_PUB)

    signature = sign(document, alice_private)
    print("[3] Digital signature created by Dr. Alice.")

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, document, None)
    print("[4] Document encrypted with AES-256-GCM.")

    wrapped_key = bob_public.encrypt(aes_key, padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    print("[5] AES key encrypted with Dr. Bob's RSA public key.")

    package = {
        "sender": "Dr. Alice", "recipient": "Dr. Bob",
        "nonce": enc(nonce), "encrypted_document": enc(ciphertext),
        "wrapped_aes_key": enc(wrapped_key), "signature": enc(signature),
        "encryption": "AES-256-GCM",
        "key_wrapping": "RSA-OAEP-SHA256",
        "signature_algorithm": "RSA-PSS-SHA256"
    }
    PACKAGE.write_text(json.dumps(package, indent=4), encoding="utf-8")
    print("[6] Secure package saved:", PACKAGE.name)

    print("\n--- Recipient side: Dr. Bob ---")
    recovered_key = bob_private.decrypt(dec(package["wrapped_aes_key"]), padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    print("AES key recovered successfully.")
    recovered = AESGCM(recovered_key).decrypt(
        dec(package["nonce"]), dec(package["encrypted_document"]), None)
    print("Document decrypted successfully.")

    valid = verify(recovered, dec(package["signature"]), alice_public)
    print("Signature verification:", "VALID" if valid else "INVALID")
    if valid:
        print("The document is authentic and has not been modified.")
    (HERE / "recovered_medical_report.txt").write_bytes(recovered)

    print("\n--- Tampering test 1: change encrypted payload ---")
    changed = bytearray(dec(package["encrypted_document"]))
    changed[0] ^= 1
    try:
        AESGCM(recovered_key).decrypt(dec(package["nonce"]), bytes(changed), None)
        print("Unexpected: modified ciphertext was accepted.")
    except InvalidTag:
        print("TAMPERING DETECTED: AES-GCM authentication failed.")

    print("\n--- Tampering test 2: change recovered document ---")
    altered_document = recovered + b"\nUnauthorized change."
    print("Signature verification:",
          "VALID" if verify(altered_document, dec(package["signature"]), alice_public)
          else "INVALID (tampering detected)")

    print("\nPrivate keys are password-protected. Never share them.")
    print("Use synthetic test data only.")

if __name__ == "__main__":
    main()
