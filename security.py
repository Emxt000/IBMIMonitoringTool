import os
import re
import keyring
from cryptography.fernet import Fernet
from config import KEY_FILE, KEYRING_SERVICE

def get_or_create_key():
    """Retrieves or generates encryption key for config files."""
    if not os.path.exists(KEY_FILE):
        key = Fernet.generate_key()
        with open(KEY_FILE, "wb") as f:
            f.write(key)
        if os.name != "nt":
            os.chmod(KEY_FILE, 0o600)
    else:
        with open(KEY_FILE, "rb") as f:
            key = f.read()
    return Fernet(key)

FERNET = get_or_create_key()

def is_valid_ip_or_hostname(address):
    """Validates IPv4 format or valid hostname."""
    ip_pattern = r"^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    if re.match(ip_pattern, address):
        return True

    hostname_pattern = r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*$"
    if re.match(hostname_pattern, address) and "." in address:
        return True

    return False

def save_keyring_pass(user, pwd):
    if user and pwd:
        keyring.set_password(KEYRING_SERVICE, user, pwd)

def get_keyring_pass(user):
    if user:
        return keyring.get_password(KEYRING_SERVICE, user)
    return None