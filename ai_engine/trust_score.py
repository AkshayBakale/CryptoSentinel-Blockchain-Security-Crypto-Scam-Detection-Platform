class CryptoTrustScoreEngine:
    """
    Unified Multi-Vector Crypto Trust Score Engine.
    Synthesizes signals from:
    1. Wallet Security History (Age, Tx frequency, Blacklists)
    2. Smart Contract Integrity (Honeypot, Mint traps, Proxy)
    3. Website OSINT (Domain age, SSL, Typosquatting)
    4. Transaction Validity (Consensus depth, Gas abnormalities)
    5. AI Scam Pattern Probability (Linguistic NLP triggers)
    """

    @staticmethod
    def calculate_composite_score(
        wallet_score: int = 80,
        contract_score: int = 80,
        website_score: int = 80,
        transaction_score: int = 85,
        ai_score: int = 90,
        weights: dict = None
    ) -> dict:
        """
        Calculates a composite Web3 Trust Score between 0 and 100.
        Higher is Safer, Lower is Risky.
        """
        if not weights:
            weights = {
                "wallet": 0.25,
                "contract": 0.25,
                "website": 0.15,
                "transaction": 0.15,
                "ai": 0.20
            }

        # Weighted calculation
        overall_score = (
            (wallet_score * weights["wallet"]) +
            (contract_score * weights["contract"]) +
            (website_score * weights["website"]) +
            (transaction_score * weights["transaction"]) +
            (ai_score * weights["ai"])
        )

        overall_score = round(overall_score, 1)

        # Risk Level Evaluation
        if overall_score >= 85:
            risk_level = "Safe"
            badge_class = "badge-safe"
            summary = "Entity demonstrates strong institutional compliance, verified on-chain history, and zero malicious telemetry flags."
        elif overall_score >= 70:
            risk_level = "Low Risk"
            badge_class = "badge-low"
            summary = "Minor standard anomalies detected, but overall security posture remains stable and credible."
        elif overall_score >= 50:
            risk_level = "Medium Risk"
            badge_class = "badge-medium"
            summary = "Caution advised. Several risk indicators identified (e.g. unverified permissions, fresh domain registration, or elevated slippage)."
        elif overall_score >= 30:
            risk_level = "High Risk"
            badge_class = "badge-high"
            summary = "DANGER: High threat exposure detected. Elevated honeypot probability or blacklisted entity linkages."
        else:
            risk_level = "Critical Risk"
            badge_class = "badge-critical"
            summary = "CRITICAL ADVISORY: Active malicious vector confirmed (Drainer signature, Flash token counterfeit, or known scam address)."

        return {
            "overall_score": overall_score,
            "risk_level": risk_level,
            "badge_class": badge_class,
            "breakdown": {
                "wallet_score": wallet_score,
                "contract_score": contract_score,
                "website_score": website_score,
                "transaction_score": transaction_score,
                "ai_score": ai_score
            },
            "summary": summary
        }

trust_score_engine = CryptoTrustScoreEngine()
