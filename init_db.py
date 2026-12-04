import os
import json
from datetime import datetime, timedelta
from app import app
from database.db import db
from database.models import (
    User, Wallet, Transaction, SmartContract, Token,
    WebsiteScan, QRScan, AIAnalysis, Threat, TrustScore, Report, ActivityLog
)

def init_database():
    """Initializes the database schema and populates enterprise seed data."""
    with app.app_context():
        # Create tables
        db.create_all()
        
        # Check if already seeded
        if User.query.filter_by(email="admin@cryptosentinel.io").first():
            print("Database already initialized with enterprise data.")
            return

        print("Seeding Enterprise Cyber Threat Intelligence Data...")

        # 1. Users
        admin_user = User(
            username="admin_secops",
            email="admin@cryptosentinel.io",
            role="admin",
            organization="CryptoSentinel SOC Command",
            api_key="cs_live_9981240_enterprise_adminkey"
        )
        admin_user.set_password("Admin@123")
        db.session.add(admin_user)

        analyst_user = User(
            username="analyst_alice",
            email="analyst@cryptosentinel.io",
            role="analyst",
            organization="CertiK Threat Intelligence",
            api_key="cs_live_7712034_analystkey"
        )
        analyst_user.set_password("Analyst@123")
        db.session.add(analyst_user)

        sample_user = User(
            username="crypto_trader_bob",
            email="user@cryptosentinel.io",
            role="user",
            organization="Independent Trader",
            api_key="cs_live_1102934_userkey"
        )
        sample_user.set_password("User@123")
        db.session.add(sample_user)
        db.session.commit()

        # 2. Wallets
        wallets = [
            Wallet(
                address="0x098b716b8aaf21512996dc57eb0615e2383e2f96",
                network="Ethereum",
                balance=17420.45,
                tx_count=2140,
                wallet_age_days=890,
                reputation="Malicious Blacklisted",
                trust_score=2,
                risk_level="Critical Risk",
                is_blacklisted=True,
                threat_tags="Lazarus Group, Ronin Bridge Exploit, OFAC Sanctioned"
            ),
            Wallet(
                address="0xda9df8235430dd3d169fb65c27e90ff8f294d135",
                network="Ethereum",
                balance=18.42,
                tx_count=320,
                wallet_age_days=45,
                reputation="Active Drainer Pool",
                trust_score=5,
                risk_level="Critical Risk",
                is_blacklisted=True,
                threat_tags="Inferno Drainer, Phishing Sweeper, Permit Abuse"
            ),
            Wallet(
                address="0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
                network="Ethereum",
                balance=2450.12,
                tx_count=18490,
                wallet_age_days=3100,
                reputation="Institutional / Public Figure",
                trust_score=98,
                risk_level="Safe",
                is_blacklisted=False,
                threat_tags="vitalik.eth, Verified Entity, Foundation"
            ),
            Wallet(
                address="0x28c6c06298d514db089934071355e5743bf21d60",
                network="Ethereum",
                balance=148500.0,
                tx_count=892000,
                wallet_age_days=2400,
                reputation="Tier-1 CEX Hot Wallet",
                trust_score=95,
                risk_level="Safe",
                is_blacklisted=False,
                threat_tags="Binance Exchange, High Liquidity, Regulated"
            )
        ]
        db.session.add_all(wallets)

        # 3. Transactions
        txs = [
            Transaction(
                tx_hash="0xflash_usdt_anomaly_transfer_9941a",
                network="BSC",
                sender="0x55d398326f99059fF775485246999027B3197955",
                receiver="0x7f2c5e4a8b291a1130d228f41103c8479e094110",
                amount=50000.0,
                token_symbol="USDT (Counterfeit)",
                confirmations=0,
                status="Mempool Dropped",
                is_flagged=True,
                risk_level="Critical Risk",
                anomaly_reason="Zero-gas mempool spoofing. Fake Tether bytecode."
            ),
            Transaction(
                tx_hash="0x88f912c4ba91d29381e0582910fa83c74901b8e49281a9c8491028391029381a",
                network="Ethereum",
                sender="0xd8da6bf26964af9d7eed9e03e53415d37aa96045",
                receiver="0x1f9840a85d5af5bf1d1762f925bdaddc4201f984",
                amount=32.5,
                token_symbol="ETH",
                confirmations=1840,
                status="Success",
                is_flagged=False,
                risk_level="Safe",
                anomaly_reason=""
            )
        ]
        db.session.add_all(txs)

        # 4. Smart Contracts
        contracts = [
            SmartContract(
                address="0xsquidgame_honeypot_contract_scam",
                name="SquidGame Meme Token",
                network="BSC",
                is_verified=False,
                owner="0x7739a8...e021 (Single EOA)",
                has_mint=True,
                has_pause=True,
                has_blacklist=True,
                is_proxy=True,
                is_honeypot=True,
                buy_tax=0.0,
                sell_tax=99.0,
                risk_score=99,
                risk_level="Critical Risk",
                decompiled_preview="// Malicious honeypot trap: sell transfer always reverts\nfunction transferFrom() public returns (bool) { revert('LOCKED'); }",
                recommendations="DO NOT BUY: Contract locks 100% of seller funds."
            ),
            SmartContract(
                address="0xdac17f958d2ee523a2206206994597c13d831ec7",
                name="Tether USD (USDT)",
                network="Ethereum",
                is_verified=True,
                owner="Tether Operations Multi-Sig",
                has_mint=True,
                has_pause=True,
                has_blacklist=True,
                is_proxy=False,
                is_honeypot=False,
                buy_tax=0.0,
                sell_tax=0.0,
                risk_score=25,
                risk_level="Low Risk",
                decompiled_preview="// Authentic Tether ERC20 implementation",
                recommendations="Official stablecoin. Features compliance pause functions."
            )
        ]
        db.session.add_all(contracts)

        # 5. Tokens
        tokens = [
            Token(
                address="0xfake_usdt_scam_token_bsc",
                symbol="USDT",
                name="Tether USD (Counterfeit)",
                network="BSC",
                total_supply="100,000,000,000",
                liquidity_usd=120.0,
                whale_percent=94.5,
                is_fake=True,
                ownership_renounced=False,
                risk_score=98,
                risk_level="Critical Risk"
            ),
            Token(
                address="0xdac17f958d2ee523a2206206994597c13d831ec7",
                symbol="USDT",
                name="Tether USD",
                network="Ethereum",
                total_supply="114,000,000,000",
                liquidity_usd=85000000.0,
                whale_percent=12.4,
                is_fake=False,
                ownership_renounced=True,
                risk_score=10,
                risk_level="Safe"
            )
        ]
        db.session.add_all(tokens)

        # 6. Website Scans
        websites = [
            WebsiteScan(
                url="https://claim-usdt-reward.net",
                domain="claim-usdt-reward.net",
                ssl_valid=True,
                domain_age_days=12,
                is_phishing=True,
                is_typosquatting=True,
                typosquat_target="tether.to",
                is_blacklisted=True,
                trust_score=4,
                risk_level="Critical Risk",
                analysis_notes="Blacklisted phishing portal impersonating official Tether reward portal with malicious wallet drainer scripts."
            ),
            WebsiteScan(
                url="https://uniswap.org",
                domain="uniswap.org",
                ssl_valid=True,
                domain_age_days=2350,
                is_phishing=False,
                is_typosquatting=False,
                is_blacklisted=False,
                trust_score=98,
                risk_level="Safe",
                analysis_notes="Verified authentic institutional portal for Uniswap Protocol."
            )
        ]
        db.session.add_all(websites)

        # 7. AI Scam Analyses
        ai_entries = [
            AIAnalysis(
                input_text="Metamask Support Alert: Synchronize your 12-word recovery phrase on our node bridge to fix stuck transactions.",
                platform="Telegram",
                scam_type="Seed Phrase & Private Key Theft",
                confidence_score=99.2,
                risk_level="Critical Risk",
                identified_keywords="12-word, recovery phrase, node bridge",
                ai_explanation="Linguistic heuristics detected clear mnemonic theft patterns. Legitimate staff will never ask for your seed phrase."
            ),
            AIAnalysis(
                input_text="Binance Official Helpdesk: We noticed suspicious login activity. DM our telegram agent your ticket number.",
                platform="Discord",
                scam_type="Fake Support / Impersonation",
                confidence_score=94.5,
                risk_level="High Risk",
                identified_keywords="helpdesk, suspicious login, dm agent",
                ai_explanation="Classic impersonation attack targeting users experiencing wallet difficulties."
            )
        ]
        db.session.add_all(ai_entries)

        # 8. Threats (Threat Intelligence Database)
        threats = [
            Threat(
                threat_type="Wallet",
                identifier="0x098b716b8aaf21512996dc57eb0615e2383e2f96",
                threat_name="Lazarus Group Primary Mixer Hopper",
                severity="Critical",
                category="State-Sponsored APT",
                description="North Korean cyber warfare syndicate laundering bridge heist proceeds via decentralized mixers.",
                status="Active"
            ),
            Threat(
                threat_type="Contract",
                identifier="0x7f2c5e4a8b291a1130d228f41103c8479e094110",
                threat_name="PinkDrainer Permit2 Sweeper",
                severity="Critical",
                category="Wallet Drainer Kit",
                description="Commercial drainer-as-a-service exploiting off-chain cryptographic signatures to steal tokens.",
                status="Active"
            ),
            Threat(
                threat_type="Domain",
                identifier="metarnask-security-fix.net",
                threat_name="Typosquatting MetaMask Phishing Hub",
                severity="High",
                category="Phishing Infrastructure",
                description="Credential harvesting portal targeting browser extension users with fake urgent security notices.",
                status="Active"
            ),
            Threat(
                threat_type="Flash USDT",
                identifier="0xflash_usdt_anomaly_transfer_9941a",
                threat_name="P2P OTC Flash Tether Scam",
                severity="High",
                category="Counterfeit Token",
                description="Unconfirmed zero-gas broadcast used to defraud OTC crypto traders in peer-to-peer exchanges.",
                status="Mitigated"
            )
        ]
        db.session.add_all(threats)

        # 9. Reports
        reports = [
            Report(
                user_id=admin_user.id,
                title="Ronin Bridge Exploiter In-Depth Forensic Audit",
                module_type="Wallet Security Analyzer",
                target_identifier="0x098b716b8aaf21512996dc57eb0615e2383e2f96",
                risk_score=99,
                risk_level="Critical Risk",
                summary="Target wallet has confirmed attribution to Lazarus Group. Over $620M in stolen assets routed through automated mixers.",
                recommendations="Block all incoming/outgoing transactions. Report to OFAC and Chainalysis."
            ),
            Report(
                user_id=analyst_user.id,
                title="SquidGame Meme Token Honeypot Audit",
                module_type="Smart Contract Scanner",
                target_identifier="0xsquidgame_honeypot_contract_scam",
                risk_score=99,
                risk_level="Critical Risk",
                summary="Static analysis confirms 99% sell tax and disabled transferFrom functions.",
                recommendations="Flag contract on all decentralized exchanges and wallet interfaces."
            )
        ]
        db.session.add_all(reports)

        # 10. Activity Logs
        logs = [
            ActivityLog(
                user_id=admin_user.id,
                action="System Bootstrap",
                details="CryptoSentinel SOC Intelligence Database initialized with verified threat signatures."
            ),
            ActivityLog(
                user_id=analyst_user.id,
                action="Honeypot Audit Executed",
                details="Scanned 0xsquidgame_honeypot_contract_scam on BSC network."
            )
        ]
        db.session.add_all(logs)

        db.session.commit()
        print("Enterprise Database initialized and populated with seed data successfully!")

if __name__ == "__main__":
    init_database()
