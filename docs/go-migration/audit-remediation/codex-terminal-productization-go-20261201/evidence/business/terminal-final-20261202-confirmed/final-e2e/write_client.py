#!/usr/bin/env python3
"""Build a local Xray Reality client config from a share report.

Usage: write_client.py SHARE_JSON PORT SOCKS_PORT OUT
The share URI itself is never printed or written to the evidence directory.
"""
import json
import sys
from urllib.parse import parse_qs, urlparse


def main():
    share_path, port, socks, out = sys.argv[1:5]
    report = json.load(open(share_path))
    uri = report["shareUri"]
    parsed = urlparse(uri)
    query = parse_qs(parsed.query)
    # Additional users created without --flow legitimately omit the flow
    # parameter; the client must then use an empty flow instead of crashing.
    flow = query.get("flow", [""])[0]
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": int(socks),
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        }],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "127.0.0.1",
                "port": int(port),
                "users": [{"id": parsed.username, "encryption": "none", "flow": flow}],
            }]},
            "streamSettings": {
                "network": "raw",
                "security": "reality",
                "realitySettings": {
                    "serverName": query["sni"][0],
                    "fingerprint": query["fp"][0],
                    "publicKey": query["pbk"][0],
                    "shortId": query["sid"][0],
                    "spiderX": "/",
                },
            },
        }],
    }
    with open(out, "w") as handle:
        json.dump(config, handle)
    assert query["security"] == ["reality"]


if __name__ == "__main__":
    main()
