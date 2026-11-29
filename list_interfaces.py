from scapy.all import get_if_list, get_if_addr, get_if_hwaddr

for iface in get_if_list():
    try:
        ip = get_if_addr(iface)
        mac = get_if_hwaddr(iface)
        print(f"Interface: {iface}")
        print(f"IP: {ip}")
        print(f"MAC: {mac}")
        print("-" * 50)
    except Exception:
        pass