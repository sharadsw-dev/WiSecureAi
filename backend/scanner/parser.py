import re
from backend.models.wifi_network import WiFiNetwork


def parse_nmcli_output(output: str):
    """
    Parse nmcli output into WiFiNetwork objects.
    """

    networks = []

    pattern = re.compile(
        r'^(.*?):'                  # SSID
        r'((?:[0-9A-Fa-f]{2}\\:){5}[0-9A-Fa-f]{2}):'   # BSSID
        r'(\d+):'                   # Signal
        r'(\d+):'                   # Channel
        r'(.*)$'                    # Security
    )

    for line in output.strip().splitlines():

        match = pattern.match(line)

        if not match:
            continue

        ssid, bssid, signal, channel, security = match.groups()

        bssid = bssid.replace("\\:", ":")

        if security == "":
            security = "Open"

        networks.append(
            WiFiNetwork(
                ssid=ssid,
                bssid=bssid,
                signal=int(signal),
                channel=int(channel),
                security=security
            )
        )

    return networks