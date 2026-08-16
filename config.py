
# Application Metadata & Files
CONFIG_FILE_ENC = "lpar_config.enc"
KEY_FILE = "secret.key"
LOG_FILE_HTML = "lpar_metrics_log.html"
KEYRING_SERVICE = "IBM_i_LPAR_Monitor"

# Default IBM i Port Mapping Matrix
SERVICES = {
    # Standard Telnet
    "TEL": {"name": "Telnet (Cleartext)", "port": 23, "cmd": "STRTCPSVR *TELNET"},
    
    # Secure Telnet (TLS/SSL)
    "TELS": {"name": "Telnet (TLS)", "port": 992, "cmd": "STRTCPSVR *TELNET"},
    
    "SMB": {"name": "NetServer (SMB)", "port": 445, "cmd": "STRTCPSVR *NETSVR"},
    "MAP": {"name": "Host Mapper", "port": 449, "cmd": "STRTCPSVR *ALL"},
    "HTTP": {"name": "HTTP Admin", "port": 2001, "cmd": "STRTCPSVR *HTTP"},
    "NAV": {"name": "Nav i", "port": 2002, "cmd": "STRTCPSVR *HTTP"},
    "SMTP": {"name": "SMTP/Mail", "port": 25, "cmd": "STRTCPSVR *SMTP"},
    "SSH": {"name": "SSH", "port": 22, "cmd": "STRTCPSVR *SSHD"},
    "NETM": {"name": "Netman (Tivoli)", "port": 31111, "cmd": "STRNETMAN"},
    "JOBM": {"name": "JobManager (Tivoli)", "port": 31114, "cmd": "STRNETMAN"},
}