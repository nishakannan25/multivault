from Crypto.Cipher import ChaCha20_Poly1305
from Crypto.Protocol.SecretSharing import Shamir
from Crypto.Random import get_random_bytes

class SecureCredentialModule:
    """
    Module 2: Secure Credential Encryption Module
    Handles ChaCha20-Poly1305 encryption for passwords/keys 
    and uses Shamir Secret Sharing to divide the key.
    """

    @staticmethod
    def split_encryption_key(key: bytes, threshold: int = 2, total_shares: int = 3) -> list:
        """
        Splits a 32-byte encryption key into multiple secret shares using Shamir Secret Sharing.
        PyCryptodome's Shamir splits 16-byte secrets, so we split the 32-byte key in half.
        Returns: list of (share_index, combined_share_data)
        """
        if len(key) != 32:
            raise ValueError("Key must be 32 bytes.")
            
        half1, half2 = key[:16], key[16:]
        shares1 = Shamir.split(threshold, total_shares, half1)
        shares2 = Shamir.split(threshold, total_shares, half2)
        
        combined_shares = []
        for i in range(total_shares):
            combined_shares.append((shares1[i][0], shares1[i][1] + shares2[i][1]))
        return combined_shares
        
    @staticmethod
    def reconstruct_encryption_key(shares: list) -> bytes:
        """
        Reconstructs the original 32-byte key from a list of minimum threshold shares.
        """
        shares1 = [(idx, data[:16]) for idx, data in shares]
        shares2 = [(idx, data[16:]) for idx, data in shares]
        
        half1 = Shamir.combine(shares1)
        half2 = Shamir.combine(shares2)
        return half1 + half2

    @staticmethod
    def encrypt_credential(key: bytes, plaintext: str) -> tuple:
        """
        Encrypts a credential using standard ChaCha20-Poly1305.
        Generates a 12-byte nonce.
        """
        nonce = get_random_bytes(12)
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        ciphertext, mac = cipher.encrypt_and_digest(plaintext.encode('utf-8'))
        return nonce, ciphertext, mac
        
    @staticmethod
    def decrypt_credential(key: bytes, nonce: bytes, ciphertext: bytes, mac: bytes) -> str:
        """
        Decrypts a ChaCha20-Poly1305 ciphertext structure.
        """
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, mac)
        return plaintext.decode('utf-8')
