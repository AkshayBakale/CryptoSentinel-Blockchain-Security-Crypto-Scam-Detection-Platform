# Database package
from database.db import db, login_manager
from database.models import (
    User, Wallet, Transaction, SmartContract, Token,
    WebsiteScan, QRScan, AIAnalysis, Threat, TrustScore, Report, ActivityLog
)
