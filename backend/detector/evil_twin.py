from collections import defaultdict
from backend.detector.vendor_detector import VendorDetector


class EvilTwinDetector:

    def __init__(self):
        self.vendor = VendorDetector()

    def analyze(self, networks):

        groups = defaultdict(list)

        # Group networks by SSID
        for network in networks:
            groups[network.ssid].append(network)

        results = []

        for ssid, aps in groups.items():

            if len(aps) <= 1:
                continue

            vendors = set()
            securities = set()
            channels = set()

            for ap in aps:
                vendors.add(self.vendor.get_vendor_prefix(ap.bssid))
                securities.add(ap.security)
                channels.add(ap.channel)

            if len(vendors) == 1 and len(securities) == 1:

                status = "Likely Enterprise Wi-Fi"

            else:

                status = "Suspicious Duplicate SSID"

            results.append({
                "ssid": ssid,
                "count": len(aps),
                "vendors": list(vendors),
                "channels": list(channels),
                "security": list(securities),
                "status": status
            })

        return results