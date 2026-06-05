from scapy.all import get_if_list, conf

# List all interface names
print("=== All interfaces ===")
for iface in get_if_list():
    print(repr(iface))          # repr shows exact string, including spaces

# Show more details (optional)
print("\n=== Detailed info ===")
print(conf.ifaces)