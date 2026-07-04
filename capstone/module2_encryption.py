from Crypto.Cipher import ChaCha20_Poly1305
from Crypto.Protocol.SecretSharing import Shamir
from Crypto.Random import get_random_bytes

class SecureEncryptionModule:
    """
    Module 2: Secure Credential Encryption Module
    Handles XChaCha20-Poly1305 authenticated encryption and Shamir Secret Sharing.
    """
    
    @staticmethod
    def split_encryption_key(key: bytes, threshold: int = 2, total_shares: int = 3) -> list:
        """
        Splits the 32-byte encryption key into multiple shares using Shamir's Secret Sharing.
        PyCryptodome's Shamir expects a 16-byte secret, so we split the 32-byte key in half.
        Returns a list of tuples: (share_index, combined_share_data)
        """
        if len(key) != 32:
            raise ValueError("Key must be exactly 32 bytes for XChaCha20.")
            
        half1 = key[:16]
        half2 = key[16:]
        
        shares1 = Shamir.split(threshold, total_shares, half1)
        shares2 = Shamir.split(threshold, total_shares, half2)
        
        combined_shares = []
        for i in range(total_shares):
            # shares1[i][0] is the index, shares1[i][1] is the byte data
            # The indices for both halves will be the same (1, 2, 3...)
            combined_shares.append((shares1[i][0], shares1[i][1] + shares2[i][1]))
            
        return combined_shares
        
    @staticmethod
    def reconstruct_encryption_key(shares: list) -> bytes:
        """
        Reconstructs the original 32-byte encryption key from the given shares.
        """
        # Split the 32-byte share data back into two 16-byte chunks
        shares1 = [(idx, share_data[:16]) for idx, share_data in shares]
        shares2 = [(idx, share_data[16:]) for idx, share_data in shares]
        
        half1 = Shamir.combine(shares1)
        half2 = Shamir.combine(shares2)
        
        return half1 + half2

    @staticmethod
    def encrypt_credential(key: bytes, plaintext: str) -> tuple:
        """
        Encrypts a plaintext credential using XChaCha20-Poly1305.
        Generates a 24-byte nonce (which triggers XChaCha20 in PyCryptodome).
        """
        nonce = get_random_bytes(24) # 24 bytes = XChaCha20
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        ciphertext, mac = cipher.encrypt_and_digest(plaintext.encode('utf-8'))
        return nonce, ciphertext, mac
        
    @staticmethod
    def decrypt_credential(key: bytes, nonce: bytes, ciphertext: bytes, mac: bytes) -> str:
        """
        Decrypts an XChaCha20-Poly1305 ciphertext back to plaintext.
        Raises ValueError if authentication (MAC) fails.
        """
        cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ciphertext, mac)
        return plaintext.decode('utf-8')
