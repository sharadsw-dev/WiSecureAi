class RiskScoreEngine:

    def calculate(self, network, weak_result, duplicate_networks):

        score = 0

        # -----------------------------
        # Security Score
        # -----------------------------
        if weak_result["risk"] == "HIGH":
            score += 50

        elif weak_result["risk"] == "MEDIUM":
            score += 20

        elif weak_result["risk"] == "LOW":
            score += 5

        # -----------------------------
        # Duplicate SSID
        # -----------------------------
        duplicate = False

        for item in duplicate_networks:

            if item["ssid"] == network.ssid:

                duplicate = True
                score += 20
                break

        # -----------------------------
        # Signal
        # -----------------------------
        if network.signal >= 90:
            score += 5

        # -----------------------------
        # Final Status
        # -----------------------------
        if score >= 70:
            status = "HIGH RISK"

        elif score >= 40:
            status = "MEDIUM RISK"

        else:
            status = "LOW RISK"

        return {
            "score": score,
            "status": status,
            "duplicate": duplicate
        }