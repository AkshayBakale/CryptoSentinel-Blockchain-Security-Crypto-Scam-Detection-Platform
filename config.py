import os

class Config:
    """CryptoSentinel Enterprise Application Configuration"""
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    
    # Secret Key for session management and CSRF protection
    SECRET_KEY = os.environ.get('SECRET_KEY', 'cryptosentinel-super-secure-token-enterprise-secops-2026-v2')
    
    # Database Configuration
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        'DATABASE_URL', 
        f"sqlite:///{os.path.join(BASE_DIR, 'cryptosentinel.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Upload and Export Paths
    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'static', 'uploads')
    REPORTS_FOLDER = os.path.join(BASE_DIR, 'static', 'reports')
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB max upload
    
    # Security Features
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    REMEMBER_COOKIE_DURATION = 86400 * 7 # 7 days
    
    # External Blockchain API Keys (Optional with mock fallbacks)
    ETHERSCAN_API_KEY = os.environ.get('ETHERSCAN_API_KEY', 'demo_key')
    BSCSCAN_API_KEY = os.environ.get('BSCSCAN_API_KEY', 'demo_key')
    POLYGONSCAN_API_KEY = os.environ.get('POLYGONSCAN_API_KEY', 'demo_key')
