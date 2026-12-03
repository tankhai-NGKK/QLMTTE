import os
import secrets

# Trong lab dùng biến môi trường; nếu chưa set thì tự sinh khóa tạm trong phiên
SECRET_KEY = os.getenv("OGK_SECRET_KEY", "dev_secret_key_change_in_prod_32bytes!")
HMAC_POLICY_KEY = os.getenv("OGK_HMAC_KEY", "dev_hmac_policy_secret_key_for_agent!").encode()
# Khóa 32-byte chuẩn AES-256-GCM
AES_GCM_KEY = os.getenv("OGK_AES_KEY", "0123456789abcdef0123456789abcdef").encode()[:32]

DATABASE_URL = "sqlite:///./ogk.db"
ACCESS_TOKEN_EXPIRE_MINUTES = 15
REFRESH_TOKEN_EXPIRE_DAYS = 7
SESSION_EXPIRE_HOURS = 12
RETENTION_DAYS = 90
