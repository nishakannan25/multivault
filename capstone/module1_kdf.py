from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA512
from Crypto.Random import get_random_bytes

class MasterKeyGenerator:
    """
    Module 1: Dynamic Key Generation
    Responsible for deriving a secure encryption key from a Master Password.
    """
    
    @staticmethod
    def generate_key(master_password: str, salt: bytes = None, iterations: int = 1000000) -> tuple:
        """Derives a 32-byte key from the master password using PBKDF2 with SHA-512."""
        if salt is None:
            salt = get_random_bytes(16)
        
        # 32 bytes required for XChaCha20-Poly1305 key
        key = PBKDF2(master_password, salt, 32, count=iterations, hmac_hash_module=SHA512)
        return key, salt
