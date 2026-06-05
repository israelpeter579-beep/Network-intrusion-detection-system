from scapy.layers.inet import IP, TCP
from scapy.packet import Raw
from scapy.sendrecv import send
import random

TARGET = "127.0.0.1"

def syn_flood():
    port = 80
    count = 200
    print(f"Launching SYN flood (DoS) to {TARGET}:{port} ({count} packets)...")
    for _ in range(count):
        sport = random.randint(1024, 65535)         # RANDOM source ports
        pkt = IP(dst=TARGET) / TCP(sport=sport, dport=port, flags="S")
        send(pkt, verbose=False)
    print("DoS flood completed.")

def port_scan():
    ports = [21, 22, 23, 25, 53, 80, 110, 143, 443]
    src_port = 12345                # FIXED – same as above
    print(f"Port scan on {TARGET} for ports: {ports} (source port {src_port})")
    for dport in ports:
        pkt = IP(dst=TARGET) / TCP(sport=src_port, dport=dport, flags="S")
        send(pkt, verbose=False)
    print("Port scan completed.")

def normal_traffic():
    print(f"Sending normal HTTP request to {TARGET}:80")
    pkt = IP(dst=TARGET) / TCP(sport=12345, dport=80, flags="PA") / Raw(load="GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    send(pkt, verbose=False)
    print("Normal traffic sent.")

def menu():
    print("\nChoose attack to simulate:")
    print("1) SYN flood (DoS)")
    print("2) Port scan (Probe)")
    print("3) Normal traffic")
    print("4) Run all attacks sequentially")
    print("5) Exit")
    return input("Enter your choice (1-5): ").strip()

if __name__ == "__main__":
    while True:
        choice = menu()
        if choice == "1":
            syn_flood()
        elif choice == "2":
            port_scan()
        elif choice == "3":
            normal_traffic()
        elif choice == "4":
            syn_flood()
            port_scan()
            normal_traffic()
            print("All attacks sent.")
        elif choice == "5":
            break
        else:
            print("Invalid choice.")