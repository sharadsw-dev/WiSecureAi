class NetworkAnalyzer:

    def analyze(self, network, risk):

        messages = []

        # Security
        if network.security == "OPEN":
            messages.append("❌ Open Wi-Fi Network")

        elif network.security == "WEP":
            messages.append("⚠ Uses WEP Encryption")

        elif network.security == "WPA":
            messages.append("⚠ Uses WPA Encryption")

        elif network.security == "WPA2":
            messages.append("✅ Protected with WPA2")

        elif network.security == "WPA3":
            messages.append("✅ Protected with WPA3")

        else:
            messages.append(f"ℹ Security: {network.security}")

        # Signal
        if network.signal >= 80:
            messages.append("📶 Excellent Signal")

        elif network.signal >= 50:
            messages.append("📶 Good Signal")

        else:
            messages.append("📶 Weak Signal")

        # Duplicate SSID
        if risk["duplicate"]:
            messages.append("⚠ Multiple Access Points Detected")

        # Overall Advice
        if risk["status"] == "LOW RISK":
            messages.append("✅ Safe to Connect")

        elif risk["status"] == "MEDIUM RISK":
            messages.append("⚠ Verify Before Connecting")

        else:
            messages.append("❌ Avoid This Network")

        return messages