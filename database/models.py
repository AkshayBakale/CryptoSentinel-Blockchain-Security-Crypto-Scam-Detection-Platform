from datetime import datetime
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import UserMixin
from database.db import db

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), default='analyst') # 'admin', 'analyst', 'user'
    organization = db.Column(db.String(120), default='CryptoSec Labs')
    api_key = db.Column(db.String(64), unique=True, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)
    
    reports = db.relationship('Report', backref='author', lazy=True, cascade="all, delete-orphan")
    activity_logs = db.relationship('ActivityLog', backref='user', lazy=True, cascade="all, delete-orphan")

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def is_admin(self):
        return self.role == 'admin'

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'organization': self.organization,
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M:%S') if self.created_at else ''
        }


class Wallet(db.Model):
    __tablename__ = 'wallets'
    
    id = db.Column(db.Integer, primary_key=True)
    address = db.Column(db.String(64), index=True, nullable=False)
    network = db.Column(db.String(20), default='Ethereum') # Ethereum, BSC, Tron, Polygon
    balance = db.Column(db.Float, default=0.0)
    tx_count = db.Column(db.Integer, default=0)
    wallet_age_days = db.Column(db.Integer, default=0)
    reputation = db.Column(db.String(30), default='Neutral') # Trusted, Neutral, Suspicious, Malicious
    trust_score = db.Column(db.Integer, default=75) # 0 to 100
    risk_level = db.Column(db.String(20), default='Low') # Safe, Low, Medium, High, Critical
    is_blacklisted = db.Column(db.Boolean, default=False)
    threat_tags = db.Column(db.String(255), default='') # comma-separated tags e.g. "Phishing, Drainer"
    details_json = db.Column(db.Text, default='{}')
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow)


class Transaction(db.Model):
    __tablename__ = 'transactions'
    
    id = db.Column(db.Integer, primary_key=True)
    tx_hash = db.Column(db.String(100), unique=True, index=True, nullable=False)
    network = db.Column(db.String(20), default='Ethereum')
    sender = db.Column(db.String(64), nullable=False)
    receiver = db.Column(db.String(64), nullable=False)
    amount = db.Column(db.Float, default=0.0)
    token_symbol = db.Column(db.String(20), default='ETH')
    confirmations = db.Column(db.Integer, default=12)
    status = db.Column(db.String(20), default='Success')
    is_flagged = db.Column(db.Boolean, default=False)
    risk_level = db.Column(db.String(20), default='Safe')
    anomaly_reason = db.Column(db.String(255), default='')
    details_json = db.Column(db.Text, default='{}')
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow)


class SmartContract(db.Model):
    __tablename__ = 'smart_contracts'
    
    id = db.Column(db.Integer, primary_key=True)
    address = db.Column(db.String(64), index=True, nullable=False)
    name = db.Column(db.String(100), default='Unknown Contract')
    network = db.Column(db.String(20), default='Ethereum')
    is_verified = db.Column(db.Boolean, default=True)
    owner = db.Column(db.String(64), default='Renounced / Multi-sig')
    has_mint = db.Column(db.Boolean, default=False)
    has_pause = db.Column(db.Boolean, default=False)
    has_blacklist = db.Column(db.Boolean, default=False)
    is_proxy = db.Column(db.Boolean, default=False)
    is_honeypot = db.Column(db.Boolean, default=False)
    buy_tax = db.Column(db.Float, default=0.0)
    sell_tax = db.Column(db.Float, default=0.0)
    risk_score = db.Column(db.Integer, default=20) # 0 to 100
    risk_level = db.Column(db.String(20), default='Low')
    decompiled_preview = db.Column(db.Text, default='')
    recommendations = db.Column(db.Text, default='')
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow)


class Token(db.Model):
    __tablename__ = 'tokens'
    
    id = db.Column(db.Integer, primary_key=True)
    address = db.Column(db.String(64), index=True, nullable=False)
    symbol = db.Column(db.String(20), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    network = db.Column(db.String(20), default='Ethereum')
    total_supply = db.Column(db.String(50), default='1,000,000,000')
    liquidity_usd = db.Column(db.Float, default=50000.0)
    whale_percent = db.Column(db.Float, default=15.0) # top 10 holders ownership %
    is_fake = db.Column(db.Boolean, default=False)
    ownership_renounced = db.Column(db.Boolean, default=True)
    risk_score = db.Column(db.Integer, default=25)
    risk_level = db.Column(db.String(20), default='Low')
    details_json = db.Column(db.Text, default='{}')
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow)


class WebsiteScan(db.Model):
    __tablename__ = 'website_scans'
    
    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.String(255), nullable=False)
    domain = db.Column(db.String(150), nullable=False)
    ssl_valid = db.Column(db.Boolean, default=True)
    domain_age_days = db.Column(db.Integer, default=365)
    is_phishing = db.Column(db.Boolean, default=False)
    is_typosquatting = db.Column(db.Boolean, default=False)
    typosquat_target = db.Column(db.String(100), default='')
    is_blacklisted = db.Column(db.Boolean, default=False)
    trust_score = db.Column(db.Integer, default=85)
    risk_level = db.Column(db.String(20), default='Safe')
    analysis_notes = db.Column(db.Text, default='')
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow)


class QRScan(db.Model):
    __tablename__ = 'qr_scans'
    
    id = db.Column(db.Integer, primary_key=True)
    qr_type = db.Column(db.String(50), default='Crypto Address') # Address, URL, Payment Request, Seed Phrase
    raw_payload = db.Column(db.Text, nullable=False)
    extracted_target = db.Column(db.String(255), default='')
    is_malicious = db.Column(db.Boolean, default=False)
    risk_score = db.Column(db.Integer, default=10)
    risk_level = db.Column(db.String(20), default='Safe')
    threat_description = db.Column(db.Text, default='')
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow)


class AIAnalysis(db.Model):
    __tablename__ = 'ai_analysis'
    
    id = db.Column(db.Integer, primary_key=True)
    input_text = db.Column(db.Text, nullable=False)
    platform = db.Column(db.String(50), default='Telegram') # Telegram, Discord, WhatsApp, Twitter/X
    scam_type = db.Column(db.String(50), default='Legitimate') # Investment Scam, Seed Phrase Scam, Wallet Drainer, Fake Support, Giveaway Scam, Clean
    confidence_score = db.Column(db.Float, default=0.95)
    risk_level = db.Column(db.String(20), default='Low')
    identified_keywords = db.Column(db.String(255), default='')
    ai_explanation = db.Column(db.Text, default='')
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow)


class Threat(db.Model):
    __tablename__ = 'threats'
    
    id = db.Column(db.Integer, primary_key=True)
    threat_type = db.Column(db.String(50), nullable=False) # Wallet, Contract, Domain, Flash USDT, Scam Message
    identifier = db.Column(db.String(255), nullable=False) # Address, URL, Contract, Hash
    threat_name = db.Column(db.String(150), nullable=False)
    severity = db.Column(db.String(20), default='High') # Safe, Low, Medium, High, Critical
    category = db.Column(db.String(50), default='Phishing')
    description = db.Column(db.Text, nullable=False)
    reported_by = db.Column(db.String(100), default='CryptoSentinel SOC')
    status = db.Column(db.String(20), default='Active') # Active, Mitigated, Verified
    detected_at = db.Column(db.DateTime, default=datetime.utcnow)


class TrustScore(db.Model):
    __tablename__ = 'trust_scores'
    
    id = db.Column(db.Integer, primary_key=True)
    entity_type = db.Column(db.String(50), nullable=False) # Wallet, Token, Contract, Website
    entity_identifier = db.Column(db.String(255), nullable=False)
    score = db.Column(db.Integer, default=85) # 0 - 100
    risk_level = db.Column(db.String(20), default='Safe') # Safe, Low Risk, Medium Risk, High Risk, Critical Risk
    breakdown_json = db.Column(db.Text, default='{}')
    evaluated_at = db.Column(db.DateTime, default=datetime.utcnow)


class Report(db.Model):
    __tablename__ = 'reports'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    title = db.Column(db.String(150), nullable=False)
    module_type = db.Column(db.String(50), nullable=False) # Wallet, Contract, Token, Website, Transaction, Flash USDT
    target_identifier = db.Column(db.String(255), nullable=False)
    risk_score = db.Column(db.Integer, default=50)
    risk_level = db.Column(db.String(20), default='Medium Risk')
    summary = db.Column(db.Text, nullable=False)
    recommendations = db.Column(db.Text, default='')
    pdf_filename = db.Column(db.String(150), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class ActivityLog(db.Model):
    __tablename__ = 'activity_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    ip_address = db.Column(db.String(50), default='127.0.0.1')
    details = db.Column(db.Text, default='')
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
