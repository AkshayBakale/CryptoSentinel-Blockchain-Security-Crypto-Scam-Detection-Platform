import re
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline

class ScamClassifierEngine:
    """
    CryptoSentinel AI Scam Detection Engine.
    Employs Scikit-Learn TF-IDF vectorization and Multinomial Naive Bayes classifier
    trained on multi-vector Web3 scam patterns (Seed phrases, Drainers, Giveaways, Support, Investment).
    """

    SCAM_CATEGORIES = [
        "Legitimate Communication",
        "Seed Phrase & Private Key Theft",
        "Fake Support / Impersonation",
        "Wallet Drainer / Malicious Permit",
        "Investment / Ponzi Fraud",
        "Celebrity Giveaway Scam"
    ]

    def __init__(self):
        self.model = self._train_model()
        
        # High-risk trigger keywords for deep heuristic inspection
        self.trigger_keywords = {
            "Seed Phrase": [r"seed\s*phrase", r"12[- ]word", r"24[- ]word", r"private\s*key", r"secret\s*recovery", r"restore\s*wallet", r"sync\s*node"],
            "Wallet Drainer": [r"claim\s*airdrop", r"permit2", r"setapprovalforall", r"unlimited\s*approval", r"free\s*mint", r"drainer", r"connect\s*now"],
            "Fake Support": [r"official\s*support", r"helpdesk", r"customer\s*service", r"ticket\s*#", r"dm\s*admin", r"verify\s*account", r"validation\s*portal"],
            "Investment Ponzi": [r"guaranteed\s*return", r"100x", r"double\s*your", r"daily\s*profit", r"passive\s*income", r"vip\s*signal", r"arbitrage\s*bot"],
            "Giveaway Scam": [r"giveaway", r"send\s*\d+\s*(eth|btc|sol)\s*get", r"elon\s*musk", r"vitalik", r"airdrop\s*event"]
        }

    def _train_model(self):
        # Comprehensive training corpus for crypto scams
        training_corpus = [
            # Legitimate
            ("Hello team, please review the latest pull request on github before our standup tomorrow.", 0),
            ("The new Ethereum Layer 2 zk-rollup improves gas scalability and transaction throughput.", 0),
            ("Are you joining the community call on Discord this Thursday to discuss decentralized governance?", 0),
            ("Bitcoin hashrate hit an all time high today according to blockchain data analytics.", 0),
            ("Can you send me the invoice for last month's UI design consulting work?", 0),
            ("The project documentation has been updated with instructions on running a local test node.", 0),
            ("Please never share your secret recovery phrase with anyone, keep it safely stored offline.", 0),
            ("I bought some ETH and BTC on Kraken and transferred them to my hardware wallet.", 0),

            # Seed Phrase & Private Key Theft
            ("Metamask Critical Notice: Your wallet requires mandatory verification. Enter your 12-word seed phrase here to avoid suspension.", 1),
            ("TrustWallet Security Alert: Synchronize your 12 or 24 word recovery phrase on our node bridge to fix stuck transactions.", 1),
            ("To resolve the RPC sync issue, paste your private key or mnemonic phrase into the recovery validator.", 1),
            ("Ledger Customer Security: Re-authenticate your hardware wallet by confirming your 24 secret recovery words immediately.", 1),
            ("Enter your 12-word backup phrase on this official web portal to restore your lost Ethereum balance.", 1),
            ("Wallet validation required: import private key or keystore json to update firmware.", 1),

            # Fake Support
            ("Hello! I am the Head of MetaMask Technical Support. Please DM me your ticket number and wallet details to resolve your issue.", 2),
            ("Binance Official Customer Helpdesk: We noticed suspicious login activity on your account. Contact our telegram support agent now.", 2),
            ("Coinbase Security Desk: Your account withdrawal is locked. Click our secure support chat link to verify identity.", 2),
            ("Trust Wallet Staff: We are actively assisting users experiencing transaction failures. Send us a direct message for priority live support.", 2),
            ("Official OpenSea Admin: Your NFT sale encountered a smart contract freeze. DM our live support desk to release trapped funds.", 2),
            ("Phantom wallet support representative here. Follow this link to re-verify your Solana account status.", 2),

            # Wallet Drainer
            ("Exclusive Airdrop Claim: 10,000 ARB tokens ready for distribution! Connect your wallet and sign the approval transaction to claim instantly!", 3),
            ("Flash Free Mint: CyberKongz Whitelist is live for the next 15 minutes only! Connect wallet and approve permit to mint your free NFT.", 3),
            ("Stake your tokens here for 2500% APY. Just connect wallet, click SetApprovalForAll, and start earning rewards.", 3),
            ("You have received an uncollected USDT voucher! Connect your Web3 wallet and confirm the contract interaction to transfer funds.", 3),
            ("URGENT: Migrating to V3 contract. Connect your wallet to claim migration voucher and sign the infinite token approval prompt.", 3),
            ("Special LayerZero rewards portal. Click connect, sign the cryptographic message, and collect 5000 ZRO tokens right now.", 3),

            # Investment / Ponzi
            ("Guaranteed 20% daily ROI! Our automated AI algorithmic trading bot trades crypto arbitrage with 0% risk. Deposit minimum 100 USDT today.", 4),
            ("Join our elite VIP Crypto pump and signals group. 100x to 500x gains guaranteed on upcoming Uniswap listings. Limited slots available!", 4),
            ("Double your cryptocurrency overnight! Invest with our registered London asset management hedge fund. 100% principal protection guarantee.", 4),
            ("High yield cloud mining contract. Deposit 1 BTC today and get 0.1 BTC daily lifetime payout without doing anything.", 4),
            ("Secret crypto staking matrix: Send 500 USDT to contract address and receive 3500 USDT automatically after 48 hours.", 4),
            ("Make $5,000 everyday from home copying our crypto whale insider trades. Deposit now to unlock the trading bot algorithm.", 4),

            # Celebrity Giveaway Scam
            ("Vitalik Buterin Official Ethereum Giveaway: To celebrate the network upgrade, send 1 to 10 ETH to the address below and get double in return!", 5),
            ("Elon Musk & Tesla Foundation 100,000,000 Doge Event: Send 5,000 DOGE to our promotional address and receive 10,000 DOGE back instantly.", 5),
            ("Donald Trump & Michael Saylor MicroStrategy Bitcoin Giveaway: First 500 participants who send 0.5 BTC will receive 1.0 BTC immediately.", 5),
            ("Binance 8th Anniversary: CZ is giving away 50,000 BNB! Transfer 5 BNB to our promotional pool and get 15 BNB back within 10 minutes.", 5),
            ("Ripple Labs Brad Garlinghouse XRP Airdrop: Send 1000 XRP to verification wallet and get 3000 XRP credited to your balance instantly.", 5)
        ]

        texts = [item[0] for item in training_corpus]
        labels = [item[1] for item in training_corpus]

        pipeline = Pipeline([
            ('tfidf', TfidfVectorizer(ngram_range=(1, 2), lowercase=True, stop_words='english')),
            ('nb', MultinomialNB(alpha=0.1))
        ])

        pipeline.fit(texts, labels)
        return pipeline

    def analyze(self, text: str, platform: str = "Telegram") -> dict:
        """
        Analyzes a chat message or social post for crypto scams.
        Returns detailed categorization, confidence, keywords, and mitigation advice.
        """
        if not text or len(text.strip()) < 5:
            return {
                "scam_type": "Legitimate Communication",
                "confidence": 0.99,
                "risk_level": "Safe",
                "risk_score": 5,
                "keywords": [],
                "explanation": "Text too short or clean to indicate malicious intent.",
                "mitigation": "Normal message. No defensive action needed."
            }

        # Model Prediction
        pred_idx = self.model.predict([text])[0]
        pred_proba = self.model.predict_proba([text])[0]
        confidence = float(np.max(pred_proba))

        # Heuristic Trigger Scanning
        detected_keywords = []
        for cat, patterns in self.trigger_keywords.items():
            for p in patterns:
                matches = re.findall(p, text, re.IGNORECASE)
                if matches:
                    detected_keywords.extend(matches)

        detected_keywords = list(set([k.lower() for k in detected_keywords]))

        # Adjust score if strong trigger keywords present
        if detected_keywords and pred_idx == 0:
            # Overrule false safe if seed phrase or drainer trigger words exist
            if any(k in ["seed phrase", "12-word", "private key", "claim airdrop", "permit2"] for k in detected_keywords):
                pred_idx = 1
                confidence = 0.94

        scam_type = self.SCAM_CATEGORIES[pred_idx]

        # Calculate Risk Score and Level
        if pred_idx == 0:
            risk_score = int((1 - confidence) * 30)
            risk_level = "Safe" if risk_score < 15 else "Low Risk"
            explanation = "The linguistic structure and contextual tokens do not match known crypto scam patterns. No unauthorized authorization requests or urgency flags were discovered."
            mitigation = "Standard caution advised. Never enter wallet credentials regardless of message context."
        elif pred_idx == 1:
            risk_score = 98
            risk_level = "Critical Risk"
            explanation = "CRITICAL ALERT: This message contains unequivocal characteristics of a Seed Phrase / Private Key harvesting campaign. Legitimate Web3 applications and support agents will NEVER request your 12/24-word secret recovery phrase or private keys."
            mitigation = "DO NOT enter your mnemonic phrase or private keys anywhere. Disconnect internet if already entered, and immediately transfer any remaining funds to a freshly generated hardware wallet address."
        elif pred_idx == 2:
            risk_score = 88
            risk_level = "High Risk"
            explanation = "Impersonation Warning: Scammers frequently pose as official support representatives or admins on Telegram, Discord, and WhatsApp. Legitimate protocol staff will never DM first or request wallet validation via external links."
            mitigation = "Block and report the user immediately. Only seek assistance through official protocol websites and verified public channels."
        elif pred_idx == 3:
            risk_score = 95
            risk_level = "Critical Risk"
            explanation = "Malicious Drainer Alert: High probability of a phishing link designed to initiate an `eth_sign`, `Permit2`, or `setApprovalForAll` contract call that transfers all ERC20/NFT assets to an adversary pool."
            mitigation = "Do not connect your wallet or sign transactions on the linked site. If already signed, use an allowance revoke tool immediately to terminate token approvals."
        elif pred_idx == 4:
            risk_score = 82
            risk_level = "High Risk"
            explanation = "Ponzi / Investment Fraud Detected: The message promises unrealistic, guaranteed returns or automated high-frequency trading bot payouts with zero downside, typical of multi-level crypto pyramids."
            mitigation = "Never send cryptocurrency to alleged investment pools or arbitrage schemes. Funds sent directly to personal wallet addresses cannot be recovered."
        else: # Celebrity Giveaway
            risk_score = 92
            risk_level = "Critical Risk"
            explanation = "Giveaway Fraud Scheme: The message mimics an official promotional event (e.g. Vitalik, Elon Musk, Binance) requesting users to 'send crypto to receive double back'. This is a classic advance-fee fraud."
            mitigation = "Never send funds under the premise of receiving double in return. No legitimate organization conducts giveaways requiring preliminary deposits."

        return {
            "scam_type": scam_type,
            "confidence": round(confidence * 100, 1),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "keywords": detected_keywords[:8],
            "explanation": explanation,
            "mitigation": mitigation,
            "platform": platform
        }

scam_detector_engine = ScamClassifierEngine()
