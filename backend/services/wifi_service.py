from backend.scanner.wifi_scanner import WiFiScanner
from backend.detector.weak_security import WeakSecurityDetector
from backend.detector.evil_twin import EvilTwinDetector
from backend.detector.risk_score import RiskScoreEngine
from backend.detector.vendor_detector import VendorDetector
from backend.detector.network_analyzer import NetworkAnalyzer
from backend.detector.recommendation import RecommendationEngine


class WiFiService:

    def __init__(self):

        self.scanner = WiFiScanner()
        self.weak_detector = WeakSecurityDetector()
        self.evil_detector = EvilTwinDetector()
        self.risk_engine = RiskScoreEngine()
        self.vendor = VendorDetector()
        self.analyzer = NetworkAnalyzer()
        self.recommendation = RecommendationEngine()

    def scan(self):

        networks = self.scanner.scan()

        suspicious_networks = self.evil_detector.analyze(networks)

        results = []
        risk_results = []

        # Analyze every network
        for network in networks:

            weak_result = self.weak_detector.analyze(network)

            risk = self.risk_engine.calculate(
                network,
                weak_result,
                suspicious_networks
            )

            advice = self.analyzer.analyze(network, risk)

            vendor_prefix = self.vendor.get_vendor_prefix(network.bssid)

            network_data = {
                "ssid": network.ssid,
                "bssid": network.bssid,
                "vendor_prefix": vendor_prefix,
                "signal": network.signal,
                "channel": network.channel,
                "security": network.security,
                "weak_security": weak_result["risk"],
                "duplicate_ssid": risk["duplicate"],
                "risk_score": risk["score"],
                "status": risk["status"],
                "recommendations": advice
            }

            results.append(network_data)
            risk_results.append(risk)

        best_network = self.recommendation.recommend(networks, risk_results)

        recommended = None

        if best_network:

            recommended = {
                "ssid": best_network.ssid,
                "bssid": best_network.bssid,
                "signal": best_network.signal,
                "channel": best_network.channel,
                "security": best_network.security
            }

        return {
            "total_networks": len(networks),
            "duplicate_ssids": suspicious_networks,
            "recommended_network": recommended,
            "networks": results
        }