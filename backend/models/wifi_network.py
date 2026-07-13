from dataclasses import dataclass


@dataclass
class WiFiNetwork:
    ssid: str
    bssid: str
    signal: int
    channel: int
    security: str