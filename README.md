# PacketWall Packet Filter

A Linux-based packet inspection and filtering tool using **Netfilter NFQUEUE**.  
Supports:
- IPv4 & IPv6 filtering via CIDR notation
- TCP/UDP port filtering (single ports or ranges, source/destination/both)
- Easy configuration via plain-text filter files
- Extensible architecture for additional rules

## Features
- **IP Filtering:** Load IPv4/IPv6 CIDR rules from `blocklist.txt`
- **Port Filtering:** Load TCP/UDP port rules from `portblock.txt`
- **Protocol-Agnostic:** Works with both IPv4 and IPv6 traffic
- **Userland Control:** All filtering is handled in user space for easy customization

## Requirements
- Linux kernel with Netfilter NFQUEUE support
- `libnetfilter_queue` development headers
- `gcc` or compatible compiler
- `iptables` / `ip6tables` (or `nftables`) for queuing packets


# Build & Run

## Create IP tables rules
```bash
sudo iptables -A INPUT -j NFQUEUE --queue-num 0 
sudo ip6tables -A INPUT -j NFQUEUE --queue-num 0
```

## Remove these rules after running
```bash
sudo iptables -F
sudo ip6tables -F
```

## Build
```bash
mkdir -p build
cd build
cmake ..
make
```

## Run
```bash
sudo ./src/packetwall_cli
```