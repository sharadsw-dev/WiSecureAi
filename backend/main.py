from backend.scanner.wifi_scanner import WiFiScanner
from backend.detector.weak_security import WeakSecurityDetector
from backend.detector.evil_twin import EvilTwinDetector
from backend.detector.risk_score import RiskScoreEngine
from backend.detector.vendor_detector import VendorDetector
from backend.detector.network_analyzer import NetworkAnalyzer


def main():

    # ----------------------------
    # Create Objects
    # ----------------------------
    scanner = WiFiScanner()
    weak_detector = WeakSecurityDetector()
    evil_detector = EvilTwinDetector()
    risk_engine = RiskScoreEngine()
    vendor = VendorDetector()
    analyzer = NetworkAnalyzer()

    # ----------------------------
    # Scan Wi-Fi Networks
    # ----------------------------
    networks = scanner.scan()

    if len(networks) == 0:
        print("No Wi-Fi networks found.")
        return

    # ----------------------------
    # Analyze Duplicate SSIDs
    # ----------------------------
    suspicious_networks = evil_detector.analyze(networks)

    print("\n")
    print("=" * 70)
    print("              WiSecureAI - Wi-Fi Security Scanner")
    print("=" * 70)

    # ----------------------------
    # Analyze Each Network
    # ----------------------------
    for index, network in enumerate(networks, start=1):

        weak_result = weak_detector.analyze(network)

        risk = risk_engine.calculate(
            network,
            weak_result,
            suspicious_networks
        )

        advice = analyzer.analyze(network, risk)

        print("\n")
        print("=" * 70)
        print(f"Network {index}")
        print("=" * 70)

        print(f"SSID            : {network.ssid}")
        print(f"BSSID           : {network.bssid}")
        print(f"Vendor Prefix   : {vendor.get_vendor_prefix(network.bssid)}")
        print(f"Signal          : {network.signal}%")
        print(f"Channel         : {network.channel}")
        print(f"Security        : {network.security}")

        print(f"Weak Security   : {weak_result['risk']}")
        print(f"Duplicate SSID  : {'YES' if risk['duplicate'] else 'NO'}")

        print(f"Risk Score      : {risk['score']}/100")
        print(f"Status          : {risk['status']}")

        print("\nRecommendations")

        for message in advice:
            print(f"  {message}")

    # ----------------------------
    # Enterprise / Evil Twin Analysis
    # ----------------------------
    print("\n")
    print("=" * 70)
    print("Enterprise / Evil Twin Analysis")
    print("=" * 70)

    if len(suspicious_networks) == 0:
        print("No duplicate SSIDs detected.")

    else:

        for item in suspicious_networks:

            print(f"\nSSID      : {item['ssid']}")
            print(f"AP Count  : {item['count']}")
            print(f"Vendor    : {', '.join(item['vendors'])}")
            print(f"Security  : {', '.join(item['security'])}")
            print(f"Channels  : {', '.join(map(str, item['channels']))}")
            print(f"Result    : {item['status']}")
            print("-" * 70)

    # ----------------------------
    # Scan Summary
    # ----------------------------
    print("\n")
    print("=" * 70)
    print("Scan Summary")
    print("=" * 70)

    print(f"Total Networks Found : {len(networks)}")
    print(f"Duplicate SSIDs      : {len(suspicious_networks)}")

    print("\nScan Completed Successfully ✅")


if __name__ == "__main__":
    main()