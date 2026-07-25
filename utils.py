import hashlib
import logging
from datetime import datetime
from cryptography.fernet import Fernet
import base64

# Configure system logger
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(),
    ]
)
logger = logging.getLogger("CyberShieldAI")

def calculate_sha256(data: bytes) -> str:
    """Calculate SHA-256 hash of byte data (used for PDF and data verification)."""
    return hashlib.sha256(data).hexdigest()

def get_file_hash(filepath: str) -> str:
    """Calculate SHA-256 hash of a file on disk."""
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

# Simple DB Encryption helper for GDPR/safety-compliant data storage
_KEY = base64.urlsafe_b64encode(hashlib.sha256(b"cybershield-encryption-key-salt").digest())
cipher_suite = Fernet(_KEY)

def encrypt_data(data: str) -> str:
    """Encrypt sensitive scan details (e.g. app package list) at rest."""
    if not data:
        return ""
    return cipher_suite.encrypt(data.encode()).decode()

def decrypt_data(token: str) -> str:
    """Decrypt sensitive scan details from database."""
    if not token:
        return ""
    try:
        return cipher_suite.decrypt(token.encode()).decode()
    except Exception:
        return "[Decryption Failed]"

# Audit logging helper
def log_audit_action(db, action: str, details: str, user_id: int = None, device_id: int = None):
    """Log application and system actions to database for forensic verification."""
    from database.models import AuditLog
    
    audit_entry = AuditLog(
        timestamp=datetime.utcnow(),
        action=action,
        details=details,
        user_id=user_id,
        device_id=device_id
    )
    db.add(audit_entry)
    try:
        db.commit()
    except Exception as e:
        db.rollback()
        logger.error(f"Failed to write audit log: {e}")
    logger.info(f"AUDIT LOG: {action} - {details}")
