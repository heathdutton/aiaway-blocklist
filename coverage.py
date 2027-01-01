"""Asks the free family filters, live, which tools they block. Needs curl, since some only speak HTTP/2."""
import concurrent.futures
import pathlib
import struct
import subprocess
import tomllib

FILTERS = {
    "1.1.1.3": "https://family.cloudflare-dns.com/dns-query",
    "AdGuard": "https://family.adguard-dns.com/dns-query",
    "CleanBrowsing": "https://doh.cleanbrowsing.org/doh/family-filter/",
    "OpenDNS": "https://doh.familyshield.opendns.com/dns-query",
    "DNS4EU": "https://child.joindns4.eu/dns-query",
    "CIRA": "https://family.canadianshield.cira.ca/dns-query",
    "Control D": "https://freedns.controld.com/family",
    "DNS for Family": "https://dns-doh.dnsforfamily.com/dns-query",
}
# A filter blocks a name by saying it doesn't exist, or by answering with one of these.
BLOCK_PAGES = ("0.0.0.0", "94.140.14.", "146.112.61.", "51.15.69.11", "75.2.78.201", "99.83.232.37")
# These prove the check itself works: every filter should block the first and allow the second.
CONTROLS = ["pornhub.com", "wikipedia.org"]


def verdict(url, name):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    query = struct.pack(">6H", 0, 0x100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", 1, 1)
    headers = ["-H", "content-type: application/dns-message", "-H", "accept: application/dns-message"]
    command = ["curl", "-sf", "--max-time", "10", *headers, "--data-binary", "@-", url]
    reply = subprocess.run(command, input=query, capture_output=True).stdout
    if len(reply) < len(query):
        return "error"
    code, pos = reply[3] & 15, len(query)
    if code not in (0, 3):
        return "error"
    for _ in range(struct.unpack(">H", reply[6:8])[0]):
        while 0 < reply[pos] < 0xC0:
            pos += reply[pos] + 1
        pos += 2 if reply[pos] else 1
        rtype, _, _, size = struct.unpack(">HHIH", reply[pos:pos + 10])
        pos += 10
        if rtype == 1 and ".".join(map(str, reply[pos:pos + size])).startswith(BLOCK_PAGES):
            return "blocks"
        pos += size
    return "blocks" if code == 3 else "misses"


def main():
    tools = tomllib.loads((pathlib.Path(__file__).parent / "blocklist.toml").read_text())["tool"]
    names = [tool["domains"][0] for tool in tools] + CONTROLS
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        rows = {name: [pool.submit(verdict, url, name) for url in FILTERS.values()] for name in names}
    print(" " * 16 + "".join(label.ljust(15) for label in FILTERS) + "missed by")
    for name, row in rows.items():
        results = [cell.result() for cell in row]
        print(name.ljust(16) + "".join(result.ljust(15) for result in results) + str(results.count("misses")))


if __name__ == "__main__":
    main()
