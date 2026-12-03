import os
import hmac
import json
import base64
import hashlib
import secrets
from passlib.context import CryptContext
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from config import HMAC_POLICY_KEY, AES_GCM_KEY

# F5: Băm mật khẩu bằng Argon2id
pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

def generate_random_token(length: int = 32) -> str:
    return secrets.token_urlsafe(length)

def generate_enroll_code() -> str:
    # Mã ghép đôi 8 ký tự dễ đọc
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(8))

# F5: Mã hóa trường nhạy cảm bằng AES-GCM (ví dụ device_fingerprint)
def encrypt_aes_gcm(plaintext: str) -> str:
    if not plaintext:
        return ""
    aesgcm = AESGCM(AES_GCM_KEY)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.b64encode(nonce + ciphertext).decode("utf-8")

def decrypt_aes_gcm(encoded: str) -> str:
    if not encoded:
        return ""
    raw = base64.b64decode(encoded.encode("utf-8"))
    nonce, ciphertext = raw[:12], raw[12:]
    aesgcm = AESGCM(AES_GCM_KEY)
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")

# F4: Ký toàn vẹn gói tin chính sách bằng HMAC-SHA256
def sign_policy_payload(policy_dict: dict) -> str:
    canonical = json.dumps(policy_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(HMAC_POLICY_KEY, canonical, hashlib.sha256).hexdigest()
