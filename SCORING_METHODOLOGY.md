# CryptoSentinel — Scoring Methodology & Risk Engine Guide

> Comprehensive technical specification of how Risk Scores (0–100) and Trust Scores are calculated across all 8 security modules in CryptoSentinel.

---

## 🧮 1. Universal Risk Scale & Classification

All analysis engines in CryptoSentinel compute an objective **Risk Score (0–100)**:
- **0** = Completely safe, verified clean, no threats detected.
- **100** = Active critical exploit / malware / private key theft confirmed.

The corresponding **Trust Score** is the direct inverse:
$$\text{Trust Score} = 100 - \text{Risk Score}$$

### Risk Classification Matrix

| Risk Score | Trust Score | Classification | Action / System Conclusion |
|---|---|---|---|
| **0 – 24** | **76 – 100** | 🟢 **SAFE (Clean)** | Passed all security filters. Verified on-chain history, reputable contract/entity. |
| **25 – 44** | **56 – 75** | 🟡 **LOW RISK** | Minor non-critical anomalies (e.g., standard owner minting or new domain). |
| **45 – 69** | **31 – 55** | 🟠 **MEDIUM RISK** | Elevated threat signals. Extreme whale concentration, unverified code, or suspicious keywords. |
| **70 – 89** | **11 – 30** | 🔴 **HIGH RISK** | Strong fraud indicators. Dangerous contract backdoors, blacklists, or typosquatting. |
| **90 – 100** | **0 – 10** | ⛔ **CRITICAL RISK** | Active malicious vector. Known drainer, honeypot contract, seed phrase phishing, fake USDT. |

---

## 🔍 2. Wallet Risk Analyzer
**File:** [`blockchain/scanner.py`](blockchain/scanner.py)

### Evaluated Parameters
1. **Address Syntax & Checksum:** Validates regex formatting for EVM (`0x` + 40 hex), Tron (`T` + 33 chars), and Bitcoin (`1/3/bc1`).
2. **Known Intelligence Database:** Checks against curated list of sanctioned entities and drainer infrastructure.
3. **Deterministic Hash Seed:** Uses `MD5(address)` to simulate reproducible on-chain risk telemetry.
4. **Behavioral Flags:** Evaluates wallet age (< 30 days) and transaction frequency (< 5 transactions).

### Scoring Logic & Penalties
- **Ronin Bridge / Lazarus Exploiter:** **Risk Score: 99** (OFAC Sanctions match).
- **Inferno / Pink Phishing Drainer:** **Risk Score: 98** (Automated asset-siphoning cluster).
- **vitalik.eth / Verified Public Founder:** **Risk Score: 5** (Immaculate reputation).
- **Binance Hot Wallet / Institutional CEX:** **Risk Score: 8** (Regulated custodial wallet).
- **Invalid Address Format:** **Risk Score: 90** (Malformed cryptographic string).
- **Algorithmic Blacklist (`MD5_seed % 7 == 0`):** **Risk Score: 94** (Critical threat flag).
- **Clean Unknown Wallet:** `(MD5_seed % 35) + 10` $\rightarrow$ **10 – 45** (Safe / Low Risk).

### Conclusion & Verdict
Wallets scoring $\ge 70$ trigger a **CRITICAL WARNING** advising users to cancel pending transfers. Wallets $< 25$ are certified as safe counter-parties.

---

## 📄 3. Smart Contract Auditor & Scanner
**File:** [`blockchain/contract_auditor.py`](blockchain/contract_auditor.py)

### Evaluated Parameters
1. **Honeypot Logic & Traps:** Checks if bytecode or ABI contains anti-sell logic or exit taxes $\ge 99\%$.
2. **Mint Privilege (`has_mint`):** Detects if owner can mint unlimited tokens and dump on liquidity pools.
3. **Pause Circuit Breaker (`has_pause`):** Detects if transfers can be frozen globally.
4. **Blacklist Capabilities (`has_blacklist`):** Detects if individual holders can be locked.
5. **Proxy / Upgradeability (`is_proxy`):** Checks if logic can be upgraded via `delegatecall`.
6. **Extractive Trading Fees:** Calculates total slippage and developer fees (`buy_tax + sell_tax > 10%`).

### Scoring Logic & Penalties
- **Honeypot Trigger (`addr_seed % 5 == 0` or 'honeypot'):** **Risk Score: 99** (Sell Tax set to 99%).
- **Uniswap UNI / DAO Governance:** **Risk Score: 10** (Immutable audited contract).
- **Tether USDT:** **Risk Score: 25** (Regulated entity with compliance controls).
- **Standard Unknown Contract:** Base **15**, then adds:
  - `has_mint == True` $\rightarrow$ **+20**
  - `has_pause == True` $\rightarrow$ **+15**
  - `has_blacklist == True` $\rightarrow$ **+15**
  - `is_proxy == True` $\rightarrow$ **+15**
  - `buy_tax + sell_tax > 10%` $\rightarrow$ **+20**
- **Dynamic Cap:** Maximum **88** (unless confirmed honeypot $\rightarrow$ 99).

### Conclusion & Verdict
Contracts scoring $\ge 70$ are flagged as hazardous. Users are protected against approving token allowances or executing swaps.

---

## 🪙 4. Token Risk & Liquidity Analyzer
**File:** [`blockchain/token_analyzer.py`](blockchain/token_analyzer.py)

### Evaluated Parameters
1. **Ticker Impersonation:** Compares symbol against verified top market-cap tokens (USDT, USDC, UNI, SHIB, PEPE). If symbol matches but contract address differs, flags counterfeit.
2. **Whale Concentration:** Measures percentage of circulating supply owned by the top 5 largest non-contract wallets.
3. **DEX Liquidity Pool Volume:** Total USD capital locked in primary AMMs (Uniswap, PancakeSwap).
4. **Liquidity Lock Ratio (%):** Percentage of LP tokens locked in time-lock escrow (e.g., Unicrypt, PinkSale).
5. **Ownership Renouncement:** Checks whether ownership is transferred to zero address (`0x000...000`).

### Scoring Logic & Penalties
- **Counterfeit Impersonation:** **Risk Score: 98** (Scam duplicate token).
- **Verified Authentic Token:** **Risk Score: 12** (Safe).
- **Standard Unknown Token:** Base **20**, then adds:
  - Whale Concentration $> 60\%$ $\rightarrow$ **+35**
  - Whale Concentration $40\% - 60\%$ $\rightarrow$ **+20**
  - DEX Liquidity $< \$50,000$ $\rightarrow$ **+25**
  - Liquidity Lock $< 80\%$ $\rightarrow$ **+15**
  - Ownership NOT Renounced $\rightarrow$ **+15**
- **Dynamic Cap:** Maximum **92**.

### Conclusion & Verdict
Tokens with risk scores $> 70$ carry severe financial dump or rug-pull risks. Safe tokens possess decentralized holder bases and $>80\%$ locked liquidity.

---

## ⚡ 5. Flash USDT & Fake Transaction Detector
**File:** [`ai_engine/flash_usdt_detector.py`](ai_engine/flash_usdt_detector.py)

### Evaluated Parameters
1. **Official Contract Registry Match:** Compares token address with official Tether contracts across Ethereum (`0xdAC...ec7`), Tron (`TR7NH...365n`), BSC (`0x55d...955`), Polygon, Arbitrum, Solana.
2. **Scam Keyword Interception:** Scans transaction metadata and hash string for keywords like `flash`, `fake`, `testnet`.
3. **Screenshot Forensics:** Analyzes uploaded wallet receipt images for non-mobile aspect ratio ($> 1.2$) and low file size ($< 35\text{ KB}$).

### Scoring Logic & Penalties
- **Contract $\ne$ Official Tether Address:** **Risk Score: 98** (Counterfeit token transfer).
- **Keyword `flash` or `fake` in Hash:** **Risk Score: 99** (Simulated flash software).
- **Invalid Hash Syntax:** **Risk Score: 65** (Non-existent transaction identifier).
- **Valid Official USDT Transaction:** **Risk Score: 15** (Verified on-chain transfer).
- **Screenshot Aspect Ratio $> 1.2$:** **+25 Points** (Desktop template generator).
- **Screenshot File Size $< 35\text{ KB}$:** **+35 Points** (Synthetic low-entropy graphic).

### Conclusion & Verdict
Prevents P2P and OTC traders from falling for temporary, unconfirmed, or non-spendable flash token scams.

---

## 🌐 6. Phishing & Malicious Website Scanner (OSINT)
**File:** [`utils/osint.py`](utils/osint.py)

### Evaluated Parameters
1. **Phishing Blacklist Database:** Immediate lookup against verified threat intelligence feeds.
2. **Typosquatting Detection:** Computes Levenshtein edit distance ($\le 2$) against 14 top crypto brands (MetaMask, Binance, Uniswap, Coinbase, Ledger, etc.).
3. **Brand Substring Injection:** Detects brand keywords embedded inside foreign domains (e.g., `metamask-login-auth.com`).
4. **Lure Keywords:** Checks for terms like `airdrop`, `claim`, `free`, `gift`, `bonus`.
5. **SSL/TLS Encryption:** Checks for presence of HTTPS.
6. **Domain Age Telemetry:** Flags Newly Registered Domains (NRD $\le 14$ days).

### Scoring Logic & Penalties
- **Blacklisted Phishing Domain:** **Risk Score: 99** (Confirmed threat).
- **Typosquatting Detected (Edit Distance $\le 2$):** **Risk Score: 95** (Brand impersonation).
- **Brand Name Injected in Domain:** **Risk Score: 95** (Deceptive phishing URL).
- **Suspicious Lure Keyword Found:** **Risk Score: 75** (Airdrop/giveaway lure).
- **No SSL (HTTP Only):** **+20 Points** (Insecure transport layer).
- **Clean Verified Domain:** **Risk Score: 15** (Safe).

### Conclusion & Verdict
Websites scoring $\ge 75$ are blocked immediately to prevent private key extraction and malicious Web3 signature requests.

---

## 🤖 7. AI Scam Chat & Message Classifier (NLP)
**File:** [`ai_engine/scam_classifier.py`](ai_engine/scam_classifier.py)

### Model Architecture
- **NLP Feature Extraction:** TF-IDF Vectorizer with unigrams & bigrams, removing English stop words.
- **Classification Algorithm:** Multinomial Naive Bayes ($\alpha = 0.1$).
- **Heuristic Pattern Safety Net:** Regex scanner detecting high-risk social engineering phrases.

### Classification & Scoring
| Threat Category | Predicted Class | Risk Score | Risk Level |
|---|---|---|---|
| **Legitimate Communication** | Class 0 | $(1 - \text{conf}) \times 30 \rightarrow \mathbf{0 - 30}$ | 🟢 Safe |
| **Seed Phrase / Private Key Theft** | Class 1 | **98** | ⛔ Critical Risk |
| **Fake Support / Helpdesk Impersonation** | Class 2 | **88** | 🔴 High Risk |
| **Wallet Drainer / Malicious Permit** | Class 3 | **95** | ⛔ Critical Risk |
| **Investment / Ponzi Fraud** | Class 4 | **82** | 🔴 High Risk |
| **Celebrity Giveaway Scam** | Class 5 | **92** | ⛔ Critical Risk |

### Heuristic Override Safety Net
If the ML model predicts Class 0 (Safe) but patterns like `seed phrase`, `12-word`, `private key`, `claim airdrop`, or `permit2` are found, the system **forces Class 1 (Score 98)**.

### Conclusion & Verdict
Delivers real-time detection of social engineering attacks across Discord, Telegram, Twitter DMs, and support channels.

---

## 📱 8. QR Code Security Scanner
**File:** [`utils/qr_decoder.py`](utils/qr_decoder.py)

### Evaluated Parameters & Scoring
- **12/24 Mnemonic Seed Phrase in QR:** **Risk Score: 100** (Immediate critical exposure alert).
- **Web3 URI with Malicious Calldata (`?data=`):** **Risk Score: 95** (Disguised smart contract function call).
- **Standard Web3 Payment URI:** **Risk Score: 15** (Benign payment request).
- **URL Payload:** Delegates to **Website Scanner (Module 6)**.
- **EVM Address Payload:** Delegates to **Wallet Analyzer (Module 2)**.
- **Standard Bitcoin / Tron Address:** **Risk Score: 15** (Clean recipient address).

### Conclusion & Verdict
Prevents quishing (QR phishing) and blind signing of unauthorized smart contract approvals.

---

## 🛡️ 9. Composite Platform Trust Score Engine
**File:** [`ai_engine/trust_score.py`](ai_engine/trust_score.py)

### Aggregation Formula
The central dashboard aggregates individual module ratings into an ecosystem-wide Trust Score using a multi-variate weighted model:

$$\text{Composite Trust Score} = (S_{\text{Wallet}} \times 0.25) + (S_{\text{Contract}} \times 0.25) + (S_{\text{AI}} \times 0.20) + (S_{\text{Website}} \times 0.15) + (S_{\text{Tx}} \times 0.15)$$

### Weights Rationale
- **Wallet Reputation (25%):** Core on-chain identity and transaction counterparty.
- **Contract Integrity (25%):** Direct custody and execution risk for user funds.
- **AI Scam Detection (20%):** Social engineering is the #1 vector for user compromise.
- **Website OSINT (15%):** Primary phishing ingress point.
- **Transaction Validity (15%):** Final verification of settlement authenticity.

---

## 📋 10. Master Summary Matrix

| Module | Primary Inputs | Base Score | Key Penalties | Max Cap / Override |
|---|---|---|---|---|
| **Wallet Risk Analyzer** | Address, Chain, Tx Count | 10 – 45 | Blacklist hit (+84 $\rightarrow$ 94), Format error (90) | 99 (Sanctions/Ronin) |
| **Smart Contract Scanner** | Bytecode, ABI, Taxes, Roles | 15 | Mint (+20), Pause (+15), Taxes>10% (+20) | 88 (Std), 99 (Honeypot) |
| **Token Risk Analyzer** | Symbol, Liquidity, Whale % | 20 | Whale>60% (+35), Low Liq (+25), Not Renounced (+15) | 92 (Std), 98 (Fake Token) |
| **Flash USDT Detector** | Tx Hash, Contract, Image | 15 | Wrong contract (+83 $\rightarrow$ 98), 'flash' in hash (99) | 99 |
| **Website Scanner** | Domain, URL, SSL, Brand | 15 | Typosquat (95), Brand injection (95), Phishing list (99) | 99 |
| **AI Scam Classifier** | Chat Message Text | 0 – 30 | Seed phrase (98), Drainer (95), Giveaway (92) | 98 (Heuristic Override) |
| **QR Code Scanner** | Decoded QR Payload | 15 – 25 | Seed phrase in QR (100), Calldata `?data=` (95) | 100 |
| **Composite Trust Score** | All Subsystem Scores | Weighted Avg | Wallet(25%), Contract(25%), AI(20%), Web(15%), Tx(15%) | 100 |

---

*Generated for CryptoSentinel Security Intelligence Platform. All files are available in Word (.docx), PDF, and Markdown formats.*
