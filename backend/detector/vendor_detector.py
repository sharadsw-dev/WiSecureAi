class VendorDetector:

    def get_vendor_prefix(self, bssid):
        """
        Extract the first 3 bytes (OUI) from a BSSID.
        """

        return ":".join(bssid.split(":")[:3])

    def same_vendor(self, bssid1, bssid2):
        """
        Compare two BSSIDs.
        Returns True if they have the same vendor prefix.
        """

        return self.get_vendor_prefix(bssid1) == self.get_vendor_prefix(bssid2)