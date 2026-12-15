from scapy.all import IP, Raw, sniff

PASS = b"password"
USER = b"username"


def handle_packet(packet):
    if packet.haslayer(Raw):
        payload = bytes(packet[Raw].load)
        if PASS in payload and USER in payload:
            src = packet[IP].src if packet.haslayer(IP) else "N/A"
            dst = packet[IP].dst if packet.haslayer(IP) else "N/A"
            print(f"Found {PASS!r} and {USER!r} in packet from {src} -> {dst}")

            for line in payload.decode("utf-8", errors="replace").splitlines():
                if "password" in line and "username" in line:
                    print(f"Payload: {line}")


sniff(prn=handle_packet, store=False)
