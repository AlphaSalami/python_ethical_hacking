#!/usr/bin/env python3

import subprocess
import sys
import re

def get_arguments():
    if len(sys.argv) != 3:
        sys.exit(f'Usage: {sys.argv[0]} <interface> <new_mac>')

    return sys.argv[1:]

def change_mac(_interface, _new_mac):
    print(f'[+] Changing MAC address for {_interface} to {_new_mac}')

    subprocess.call(['ifconfig', _interface, 'down'])
    subprocess.call(['ifconfig', _interface, 'hw', 'ether', _new_mac])
    subprocess.call(['ifconfig', _interface, 'up'])

def check_mac(_interface):
    print(f'[?] Checking MAC address for {_interface}')

    ifconfig_result = subprocess.check_output(['ifconfig', _interface])
    mac_result = re.search(rb'\w\w:\w\w:\w\w:\w\w:\w\w:\w\w', ifconfig_result)

    if mac_result:
        return mac_result.group(0).decode("utf-8")
    else:
        print(f'[-] Failed to find MAC address for {_interface}')
        return None

if __name__ == '__main__':
    interface, new_mac = get_arguments()

    initial_mac = check_mac(interface)
    print(f'[+] Initial MAC address: {initial_mac}')

    change_mac(interface, new_mac)
    changed_mac = check_mac(interface)

    if changed_mac == new_mac:
        print(f'[+] MAC address successfully changed to {new_mac}')
    else:
        print(f'[-] MAC address unchanged')