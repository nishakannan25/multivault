from Crypto.Cipher import ChaCha20_Poly1305
from Crypto.Random import get_random_bytes

class SecureMessageModule:
    """
    Module 1: Secure Message Encryption Module
    Responsible for encrypting sensitive messages or notes.
    Uses ChaCha20-Poly1305 for strong confidentiality and integrity.
    """

    @staticmethod
    def encrypt_message(key: bytes, plaintext: str) -> tuple:
        """
        Encrypts a plaintext message using standard ChaCha20-Poly1305.
        Generates a 12-byte nonce for standard ChaCha20.
        """
        if len(key) != 32:
            raise ValueError("Key must be 32 bytes.")
            
        nonce = get_random_bytes(12) # 12 bytes = Standard ChaCha20
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        ciphertext, mac = cipher.encrypt_and_digest(plaintext.encode('utf-8'))
        return nonce, ciphertext, mac

    @staticmethod
    def decrypt_message(key: bytes, nonce: bytes, ciphertext: bytes, mac: bytes) -> str:
        """
        Decrypts a ChaCha20-Poly1305 ciphertext back to plaintext.
        Validates the Poly1305 authentication tag (MAC) automatically.
        """
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, mac)
        return plaintext.decode('utf-8')
