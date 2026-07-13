import subprocess

from backend.scanner.parser import parse_nmcli_output

class WiFiScanner:

    def __init__(self):

        self.command = [
            "nmcli",
            "-t",
            "-f",
            "SSID,BSSID,SIGNAL,CHAN,SECURITY",
            "device",
            "wifi",
            "list"
        ]

    def scan(self):

        try:

            result = subprocess.run(
                self.command,
                capture_output=True,
                text=True,
                check=True
            )

            return parse_nmcli_output(result.stdout)

        except subprocess.CalledProcessError as e:

            print("Scanning Failed")

            print(e)

            return []