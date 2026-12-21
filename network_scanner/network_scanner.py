#!/usr/bin/env python3

import scapy.all as scapy
import sys

def scan(ip):
    arp_request = scapy.ARP(pdst=ip)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast/arp_request

    answered, unanswered = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)

    clients_list = []
    for element in answered:
        client_dict = {'ip': element[1].psrc, 'mac': element[1].hwsrc}
        clients_list.append(client_dict)

    return clients_list

def print_result(results_list):
    print('-'*37+'\nIP\t\t\t\t\tMAC Address\n'+'-'*37)
    for client in results_list:
        print(f"{client['ip']}\t\t{client['mac']}")

def get_ip():
    if len(sys.argv) != 2:
        sys.exit(f'Usage: {sys.argv[0]} <ip>')

    return sys.argv[1]

if __name__ == "__main__":
    ip = get_ip()
    scan_result = scan(ip)
    print_result(scan_result)
