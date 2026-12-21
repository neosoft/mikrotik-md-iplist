from datetime import datetime, UTC
import ipaddress
import sys

import requests

MD_IP_URLS_V4 = [
    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/refs/heads/master/geolite2_country/country_md.netset",
    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/refs/heads/master/ip2location_country/ip2location_country_md.netset",
    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/refs/heads/master/ipdeny_country/id_country_md.netset",
    "https://raw.githubusercontent.com/firehol/blocklist-ipsets/refs/heads/master/ipip_country/ipip_country_md.netset",
]
REQUEST_TIMEOUT = 30
MIN_ENTRIES_V4 = 50

today = datetime.now(UTC).strftime("%c") + " UTC"


def fetch_and_validate(url, family):
    response = requests.get(url, timeout=REQUEST_TIMEOUT)
    response.raise_for_status()

    networks = []
    for raw_line in response.text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        network = ipaddress.ip_network(line, strict=False)
        if not isinstance(network, family):
            raise ValueError(
                f"Wrong address family from {url}: got {network!r}, expected {family.__name__}"
            )
        networks.append(network)
    return sorted(networks)


def write_rsc(networks, output_file, list_name, header):
    lines = [f"# Generated on {today}", header]
    lines.extend(f"add list={list_name} address={n}" for n in networks)
    with open(output_file, "w") as writer:
        writer.write("\n".join(lines))


def generate_rsc(urls, output_file):
    family = ipaddress.IPv4Network
    list_name = "md-ips"
    header = "/ip firewall address-list"
    min_entries = MIN_ENTRIES_V4

    unique_networks = set()
    for url in urls:
        source_networks = fetch_and_validate(url, family)
        if len(source_networks) < min_entries:
            raise ValueError(
                f"Refusing to write {output_file}: got {len(source_networks)} entries "
                f"from {url}, minimum is {min_entries} (suspicious upstream response)"
            )
        unique_networks.update(source_networks)

    networks = sorted(ipaddress.collapse_addresses(unique_networks))

    for n in networks:
        print(f"Adding IP: {n}")

    write_rsc(networks, output_file, list_name, header)


def main():
    print(today)
    generate_rsc(MD_IP_URLS_V4, "md-ips-v4.rsc")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FATAL: {exc}", file=sys.stderr)
        sys.exit(1)
