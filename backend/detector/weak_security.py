from backend.models.wifi_network import WiFiNetwork


class WeakSecurityDetector:

    def analyze(self, network: WiFiNetwork):

        security = network.security.upper()

        if security == "" or security == "OPEN":
            return {
                "risk": "HIGH",
                "reason": "Open network (no encryption)"
            }

        elif "WEP" in security:
            return {
                "risk": "HIGH",
                "reason": "WEP encryption is insecure"
            }

        elif "WPA3" in security:
            return {
                "risk": "LOW",
                "reason": "Uses WPA3 encryption"
            }

        elif "WPA2" in security:
            return {
                "risk": "LOW",
                "reason": "Uses WPA2 encryption"
            }

        elif "WPA" in security:
            return {
                "risk": "MEDIUM",
                "reason": "Older WPA encryption"
            }

        return {
            "risk": "UNKNOWN",
            "reason": "Unknown security type"
        }