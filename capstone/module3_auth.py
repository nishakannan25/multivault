from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import pyotp
import qrcode
import io
import base64
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

ph = PasswordHasher()

class AuthRetrievalModule:
    """
    Module 3: Authentication and Secure Retrieval Module
    Handles user authentication using Argon2id master password hashing 
    and multi-factor authentication using QR-based TOTP verification.
    """

    @staticmethod
    def derive_encryption_key(master_password: str, salt: bytes) -> bytes:
        """
        Derives a strict 32-byte encryption key for ChaCha20 from the Master Password.
        We use PBKDF2 over the master password with a stored salt to generate exactly 32 raw bytes.
        """
        return PBKDF2(master_password, salt, 32, count=100000, hmac_hash_module=SHA256)

    @staticmethod
    def hash_master_password(password: str) -> str:
        """Hashes the user's master password with Argon2id for database storage."""
        return ph.hash(password)

    @staticmethod
    def verify_master_password(password: str, hashed: str) -> bool:
        """Verifies the input password against the Argon2id hash."""
        try:
            return ph.verify(hashed, password)
        except VerifyMismatchError:
            return False

    @staticmethod
    def generate_totp_secret() -> str:
        """Generates a raw base32 secret for TOTP multi-factor authentication."""
        return pyotp.random_base32()

    @staticmethod
    def get_totp_uri(secret: str, username: str) -> str:
        """Returns the provisioning URI for authenticator apps (like Google Authenticator)."""
        return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name="MultilayerVault")

    @staticmethod
    def generate_qr_code_base64(uri: str) -> str:
        """Generates a QR Code image encoded as a base64 string for embedding in the dashboard."""
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=10,
            border=4,
        )
        qr.add_data(uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        img_str = base64.b64encode(buf.getvalue()).decode("utf-8")
        return img_str

    @staticmethod
    def verify_totp(secret: str, otp_token: str) -> bool:
        """Verifies a 6-digit TOTP token against the standard RFC 6238 30-sec window."""
        totp = pyotp.TOTP(secret)
        return totp.verify(otp_token)
