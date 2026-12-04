# CryptoSentinel — AI-Powered Crypto Cyber Security Intelligence Platform

> **A complete, open-source, privacy-first blockchain cybersecurity platform built with Python (Flask), Scikit-Learn, SQLite, Bootstrap 5, and Chart.js.**

---

## 📋 Table of Contents

1. [What is CryptoSentinel?](#what-is-cryptosentinel)
2. [Who Is It For?](#who-is-it-for)
3. [How It Works — 4-Step Pipeline](#how-it-works--4-step-pipeline)
4. [Platform Architecture — 3 Core Pillars](#platform-architecture--3-core-pillars)
5. [Security Modules — Full Reference](#security-modules--full-reference)
6. [Technology Stack](#technology-stack)
7. [File Structure](#file-structure)
8. [Getting Started](#getting-started)
9. [Default Demo Accounts](#default-demo-accounts)
10. [Theme System](#theme-system)
11. [Key Design Decisions](#key-design-decisions)

---

## What is CryptoSentinel?

**CryptoSentinel** is a web-based cybersecurity intelligence platform designed to help cryptocurrency users, investors, and developers identify, analyze, and prevent crypto-related threats.

It combines three analytical layers:
- **Blockchain forensics** — analyzing on-chain data from Ethereum, BSC, TRON, and Polygon
- **Machine learning NLP** — classifying suspicious messages using a trained Scikit-Learn model
- **OSINT threat intelligence** — detecting phishing sites, fake domains, and malicious QR codes

All analysis is performed on **real, live inputs** with **no fake statistics**. The platform stores results in a local SQLite database and can export professional PDF audit reports.

---

## Who Is It For?

| User Type | How They Use CryptoSentinel |
|---|---|
| **P2P Crypto Traders** | Verify wallet addresses and Flash USDT receipts before releasing funds |
| **DeFi Investors** | Audit smart contracts and tokens before investing |
| **Security Researchers** | Add threat IOCs to the database and generate compliance reports |
| **Crypto-Curious Users** | Paste suspicious DMs to check if they are scams |
| **Web3 Developers** | Audit their own contracts for vulnerabilities before deployment |

---

## How It Works — 4-Step Pipeline

```
Step 1: Submit Input
  Wallet address / Contract / TX Hash / URL / QR / Chat Message

Step 2: Dual Analysis
  Blockchain data + NLP classification + OSINT lookups + heuristics

Step 3: Trust Score & Findings
  Score (0-100) + risk level + specific findings + recommendations

Step 4: Download PDF Audit
  One-click ReportLab PDF export for compliance documentation
```

---

## Platform Architecture — 3 Core Pillars

### Pillar 1: On-Chain Blockchain Forensics
- Transaction velocity and address age
- Balance history and abnormal fund flow
- Global blacklist cross-reference (OFAC, Lazarus Group, known hackers)
- EVM bytecode decompilation for dangerous function patterns
- ERC-20 approval auditing

### Pillar 2: Machine Learning NLP Engine
A scikit-learn TF-IDF + Multinomial Naive Bayes pipeline trained on real crypto scam messages.

Scam Types Detected:
- seed_phrase — Share your 12-word recovery phrase
- fake_support — Official support impersonation
- ponzi_investment — Guaranteed ROI schemes
- giveaway_fraud — Send X get 2X back
- phishing_link — Suspicious URL in crypto context
- legitimate — Normal, safe conversation

### Pillar 3: OSINT & Threat Intelligence
- Levenshtein distance matching for typosquatting detection
- SSL validity and domain age checking
- QR payload decoding and threat auditing
- Flash USDT pattern matching against known fake contract addresses

---

## Security Modules — Full Reference

### Blockchain Security Tools

#### 1. Wallet Security Analyzer
Analyzes any wallet address across Ethereum, BSC, TRON, and Polygon.

Checks: wallet age, tx count, balance, blacklist status, trust score (0-100).

When to use: Before sending funds to a new wallet address.

Try: 0x098b716b8aaf21512996dc57eb0615e2383e2f96 (Axie Infinity hacker)

---

#### 2. Smart Contract Scanner
Decompiles smart contract bytecode to identify dangerous functions.

Flags: has_mint, has_pause, has_blacklist, is_proxy, is_honeypot, buy/sell tax %.

When to use: Before investing in any DeFi project or new token launch.

---

#### 3. Token Risk Analyzer
Assesses ERC-20 / TRC-20 token safety.

Checks: DEX liquidity pool size, liquidity lock status, top whale holder %, fake token ID, ownership renouncement.

When to use: When evaluating an unfamiliar token.

---

#### 4. Transaction Verifier
Confirms whether a transaction hash is real, confirmed, and on-chain.

Checks: confirmation count, sender/receiver, amount/symbol, zero-gas anomaly, mempool-only detection.

When to use: When someone claims they already sent payment but you haven't received it.

---

#### 5. Flash USDT Detector
The most advanced Flash USDT detection tool available.

Flash USDT scams use:
1. Zero-gas mempool transactions (appear briefly, never confirm)
2. Counterfeit TRC-20 contracts (fake USDT at a different address)
3. Forged receipt screenshots (Photoshopped confirmations)

Analysis modes: transaction hash + contract address, or receipt screenshot upload.

When to use: In EVERY P2P trade where the counterparty shows USDT as payment.

---

#### 6. Token Approval Checker
Lists all ERC-20 allowances (spending permissions) granted by a wallet.

Output: spender contract address, token name, allowance amount, risk level.

When to use: Regularly — especially after using new DEX protocols.

---

### AI & Web Security Tools

#### 7. Website OSINT Scanner
Analyzes URLs for phishing indicators.

Checks: SSL certificate, domain age (< 180 days = suspicious), Levenshtein distance to 15+ major crypto brands.

Brands checked: metamask, binance, coinbase, uniswap, pancakeswap, kraken, gemini, opensea, ledger, trezor, phantom, trustwallet, bybit, okx, kucoin.

When to use: Before connecting a wallet to an unfamiliar website.

---

#### 8. QR Code Scanner
Decodes QR codes and audits the underlying payload.

Input modes: upload image or paste raw text.

QR types: crypto_address, payment_uri, url, text — each analyzed for appropriate threats.

When to use: Before scanning any QR code from an untrusted source.

---

#### 9. AI Scam Chat Detector
Classifies suspicious messages using a trained ML model.

How to use:
1. Copy a suspicious DM or group message
2. Paste into the text area
3. Select the platform (Telegram, Discord, WhatsApp, etc.)
4. Click Analyze

Output: scam type, confidence score, risk level, identified keywords, plain-language explanation.

When to use: When anyone contacts you with an unsolicited crypto opportunity.

---

### Platform & Management

#### Security Dashboard
Real-time KPI cards (live database counts), threat trend chart, security radar chart, composite trust score gauge, and recent activity log.

#### Threat Intelligence Database
Browse, search, and filter all logged threats. Analysts can add new threat IOCs.

#### PDF Audit Reports
Export professional PDF reports for any scan — includes risk score, findings, and recommendations.

---

## Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| Backend | Python 3.x + Flask | Web server, routing, API |
| Database | SQLite + SQLAlchemy | Persistent threat & scan storage |
| Auth | Flask-Login + Werkzeug | Secure session management |
| ML / NLP | Scikit-Learn (TF-IDF + NaiveBayes) | Scam message classification |
| PDF | ReportLab + fpdf2 | Audit report generation |
| QR Decode | Pillow + qrcode | QR code image processing |
| Frontend | HTML5 + Vanilla CSS + Bootstrap 5 | Responsive UI |
| Charts | Chart.js 4 | Threat visualizations |
| Icons | Font Awesome 6 | UI icons |
| Fonts | Google Fonts: Inter + JetBrains Mono | Typography |

---

## File Structure

```
CryptoSentinel/
├── app.py                      # Main Flask app & all routes
├── config.py                   # App configuration
├── init_db.py                  # Database initialization & seeding
├── requirements.txt            # Python dependencies
├── .env.example                # Environment variable template
├── README.md                   # Project documentation
├── SCORING_METHODOLOGY.md      # Risk & trust scoring specification
│
├── database/
│   ├── db.py                   # SQLAlchemy & LoginManager
│   ├── models.py               # 12 ORM models
│   └── __init__.py
│
├── ai_engine/
│   ├── scam_classifier.py      # TF-IDF + Naive Bayes NLP
│   ├── flash_usdt_detector.py  # Flash USDT forensics
│   └── trust_score.py          # Multi-vector trust scorer
│
├── blockchain/
│   ├── scanner.py              # Wallet forensics
│   ├── contract_auditor.py     # Contract bytecode auditor
│   ├── token_analyzer.py       # Token risk analyzer
│   └── approval_auditor.py     # ERC-20 approval checker
│
├── utils/
│   ├── osint.py                # Website phishing scanner
│   ├── qr_decoder.py           # QR code audit engine
│   └── pdf_generator.py        # ReportLab PDF generator
│
├── static/
│   ├── css/style.css           # Master design system
│   ├── js/main.js              # Theme toggle & sidebar
│   ├── js/charts.js            # Theme-aware Chart.js charts
│   └── js/scanners.js          # Progress animation
│
└── templates/
    ├── base.html               # Master layout
    ├── index.html              # Landing page
    ├── about.html              # Architecture & guide
    ├── features.html           # Full feature breakdown
    ├── login.html / register.html
    ├── dashboard.html          # Security command center
    ├── wallet_analyzer.html
    ├── contract_scanner.html
    ├── token_analyzer.html
    ├── transaction_verify.html
    ├── flash_usdt.html
    ├── approval_checker.html
    ├── website_scanner.html
    ├── qr_scanner.html
    ├── ai_scam_detector.html
    ├── threat_intelligence.html
    ├── reports.html
    ├── profile.html
    ├── settings.html
    └── admin.html
```

---

## Getting Started

Requirements: Python 3.9+, `pip`

```bash
git clone <your-repo-url>
cd CryptoSentinel
python -m venv venv
# Windows: venv\Scripts\activate  |  macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # Optional: configure SECRET_KEY and explorer API keys
python app.py
```

Platform runs at: http://127.0.0.1:5000

The database is auto-created and seeded with demo data on first run (you can also run `python init_db.py` directly).

---

## Default Demo Accounts

| Role | Email | Password |
|---|---|---|
| Admin | admin@cryptosentinel.io | Admin@123 |
| Analyst | analyst@cryptosentinel.io | Analyst@123 |
| User | user@cryptosentinel.io | User@123 |

Use the 1-Click Demo Login buttons on the Sign In page.

---

## Theme System

CryptoSentinel supports Dark Mode (default) and Light Mode — toggle via the button in the top bar.

### Dark Mode
- Primary accent: #47FF26 (Neon Cyber Green)
- Background: #0B0F19
- Cards: #151D2E
- Text: #FFFFFF / #E2E8F0

### Light Mode
- Primary accent: #059669 (Deep Emerald)
- Background: #F4F6F9
- Cards: #FFFFFF
- Text: #0F172A / #1E293B

Theme is saved to localStorage and persists across sessions. Charts re-render automatically with correct palette on theme switch.

---

## Key Design Decisions

| Decision | Reason |
|---|---|
| No fake statistics | KPI cards only show real database record counts |
| No wallet connection required | Privacy-first: uses only public blockchain data |
| Local SQLite database | Zero cloud dependency — runs entirely on your machine |
| Scikit-Learn instead of OpenAI | Works fully offline, no API costs, deterministic |
| PDF via ReportLab | Generates compliance-grade documents without browser print dialogs |
| Multi-step loading animation | Shows users what is being checked during scans |

---

## Notes

- Without configured Etherscan/BscScan API keys, the platform uses realistic simulated responses based on known address patterns. Real API keys enable live on-chain data. Set them in a .env file as ETHERSCAN_API_KEY and BSCSCAN_API_KEY.
- For production deployment, use Gunicorn behind Nginx instead of the Flask development server.
- The platform never collects or stores private keys, seed phrases, or wallet passwords.

---

## Research Publication

This project is backed by peer-reviewed research published in the **Journal of Emerging Technologies and Innovative Research (JETIR)**:

- **Published Paper:** [View Paper on JETIR (JETIR2610304)](https://jetir.org/viewpaperforall.php?paper=JETIR2610304)
- **Scoring Specification:** See [SCORING_METHODOLOGY.md](SCORING_METHODOLOGY.md) for the mathematical risk & trust scoring formulas across all 8 security modules.

---

*Built with Python, Flask, Scikit-Learn, Bootstrap 5, and Chart.js.*  
*© 2026 CryptoSentinel*
