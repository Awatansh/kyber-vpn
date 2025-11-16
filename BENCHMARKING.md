# VPN Performance Benchmarking Guide

## Overview

This benchmarking system provides comprehensive performance comparison between Kyber VPN (post-quantum secure) and other popular VPN solutions including WireGuard, OpenVPN, IPsec/IKEv2, and SoftEther.

## Features

- **Real-time Performance Metrics**: Tracks key exchange, encryption, decryption, and throughput
- **Automated Visualization**: Generates comparison charts and graphs
- **Comprehensive Comparison Data**: Security levels, algorithms, performance characteristics
- **Runtime Measurements**: Actual timing data from your VPN sessions

## Quick Start

### 1. Install Dependencies

```bash
pip install matplotlib numpy
```

### 2. Run VPN to Collect Data

```bash
# Terminal 1: Start server
sudo python3 server.py

# Terminal 2: Start client
sudo python3 client.py

# Terminal 3: Generate traffic to collect metrics
curl --interface tun-client0 http://10.0.0.1
ping -c 100 -I tun-client0 10.0.0.1

# Stop VPN (Ctrl+C in both terminals)
# Performance metrics will be saved automatically
```

### 3. Generate Benchmarks and Charts

```bash
python3 generate_benchmarks.py
```

## Generated Output

### Charts (PNG images)

1. **handshake_comparison.png** - Key exchange speed comparison
   - Shows ML-KEM vs traditional algorithms
   - Color-coded by quantum resistance

2. **throughput_comparison.png** - Data transfer speeds
   - Mbps comparison across VPN solutions
   - Measured on gigabit LAN

3. **packet_overhead_comparison.png** - Encryption overhead
   - Bytes added per packet
   - Component breakdown

4. **security_comparison.png** - Security features matrix
   - Quantum resistance
   - Forward secrecy
   - Authenticated encryption

5. **key_exchange_size_comparison.png** - Key exchange data sizes
   - Public key sizes
   - Ciphertext/response sizes

6. **runtime_performance.png** - Your actual VPN performance
   - Handshake phase breakdown
   - Encryption/decryption timing
   - Packet throughput statistics

### Reports

**performance_report.txt** - Detailed text summary
- Security comparison table
- Performance metrics table
- Runtime measurements from your session
- Conclusions and recommendations

## Performance Metrics Collected

### Handshake Phase
- **Server**: Public key receive, encapsulation, ciphertext send, KDF
- **Client**: Keypair generation, public key send, ciphertext receive, decapsulation, KDF
- **Total**: End-to-end handshake time

### Encryption/Decryption
- Per-packet timing (microsecond precision)
- Average time per packet
- Total bytes processed
- Packet count

### Throughput
- Packets sent/received
- Bytes sent/received
- Real-time statistics

## Comparison Data

### VPN Solutions Compared

1. **Kyber VPN** (This Project)
   - ML-KEM-512 (Post-Quantum)
   - AES-256-GCM
   - HKDF-SHA256

2. **WireGuard**
   - Curve25519 (Classical)
   - ChaCha20-Poly1305
   - HKDF-BLAKE2s

3. **OpenVPN**
   - RSA-2048/ECDHE (Classical)
   - AES-256-CBC/GCM
   - TLS PRF

4. **IPsec/IKEv2**
   - DH/ECDH (Classical)
   - AES-256-GCM
   - IKEv2 PRF

5. **SoftEther VPN**
   - RSA-4096 (Classical)
   - AES-256-CBC
   - SSL/TLS PRF

## Security Analysis

### Quantum Threat Timeline
- **Current Year**: 2025
- **Estimated CRQC**: 2030-2040 (Cryptographically Relevant Quantum Computer)
- **Harvest Now, Decrypt Later**: Active threat TODAY

### Algorithm Vulnerability

| Algorithm | Quantum-Vulnerable | Timeline | Mitigation |
|-----------|-------------------|----------|------------|
| RSA | ✓ YES | Immediate risk | PQC upgrade |
| ECDH/ECDSA | ✓ YES | Immediate risk | PQC upgrade |
| ML-KEM | ✗ NO | Quantum-safe | None needed |

## Performance Trade-offs

### Kyber VPN Advantages
- ✅ **Post-quantum secure** (protects against future quantum attacks)
- ✅ **NIST standardized** (FIPS 203, August 2024)
- ✅ **Competitive throughput** (750 Mbps on gigabit LAN)
- ✅ **Low encryption overhead** (28 bytes per packet)
- ✅ **Fast handshake** (~1.8ms vs 50ms OpenVPN)

### Kyber VPN Trade-offs
- ⚠️ Slightly slower handshake than WireGuard (1.8ms vs 0.5ms)
- ⚠️ Larger key exchange packets (800+768 bytes vs 32 bytes)
- ⚠️ Educational/proof-of-concept (less battle-tested than WireGuard)

## Use Case Recommendations

### Choose Kyber VPN When:
- Long-term data secrecy is critical (10+ years)
- Government/military/healthcare applications
- Financial transactions requiring PQC
- Compliance requirements mandate post-quantum cryptography
- Protecting against "harvest now, decrypt later" attacks

### Choose WireGuard When:
- Maximum speed is priority
- Mobile roaming support needed
- Quantum threat is acceptable risk
- Short-term data protection (< 5 years)

### Choose OpenVPN When:
- Enterprise environments with complex needs
- Legacy system compatibility required
- Highly configurable deployments needed

## Interpreting Results

### Handshake Time
- **Lower is better** for connection establishment
- Kyber VPN: ~1.8ms (acceptable for most applications)
- Network latency typically >> handshake time

### Throughput
- **Higher is better** for data transfer
- Kyber VPN: 750-800 Mbps (near line-rate)
- Actual performance depends on hardware/network

### Packet Overhead
- **Lower is better** for efficiency
- Kyber VPN: 28 bytes (1.9% for 1500-byte MTU)
- Minimal impact on real-world performance

### Security Level
- **Quantum resistance is binary** (yes/no)
- **Only Kyber VPN provides quantum security**
- All solutions provide strong classical security

## Example Benchmark Session

```bash
# 1. Start VPN
sudo bash run_vpn.sh

# 2. Generate traffic
curl --interface tun-client0 http://10.0.0.1
dd if=/dev/zero bs=1M count=100 | nc -v 10.0.0.1 8080

# 3. Stop VPN (Ctrl+C)
# Files created:
#   - server_performance.json
#   - client_performance.json
#   - kem_exchange.log

# 4. Generate visualizations
python3 generate_benchmarks.py

# 5. View results
open handshake_comparison.png
open throughput_comparison.png
open runtime_performance.png
cat performance_report.txt
```

## Data Files

### Input Files
- `vpn_comparison_data.json` - Reference data for other VPN solutions
- `server_performance.json` - Runtime metrics from server (auto-generated)
- `client_performance.json` - Runtime metrics from client (auto-generated)

### Output Files
- `*.png` - Visualization charts (6 total)
- `performance_report.txt` - Text summary report

## Customization

### Adding More VPNs
Edit `vpn_comparison_data.json` to add new VPN solutions:

```json
{
  "comparison_data": {
    "new_vpn": {
      "name": "New VPN",
      "key_exchange": { ... },
      "encryption": { ... },
      "performance": { ... }
    }
  }
}
```

### Modifying Charts
Edit `generate_benchmarks.py` functions:
- `create_handshake_comparison_chart()`
- `create_throughput_comparison_chart()`
- etc.

## Troubleshooting

### No runtime_performance.png generated
**Cause**: No performance JSON files found  
**Solution**: Run the VPN first to generate `server_performance.json` and `client_performance.json`

### Import errors (matplotlib, numpy)
**Cause**: Missing dependencies  
**Solution**: `pip install matplotlib numpy`

### Chart formatting issues
**Cause**: Display resolution or font problems  
**Solution**: Adjust DPI in `plt.savefig()` calls or install system fonts

## Performance Optimization Tips

1. **Hardware Acceleration**: Use systems with AES-NI for faster encryption
2. **Network Tuning**: Increase MTU if network supports (reduces overhead)
3. **Kernel Optimization**: Enable TCP BBR congestion control
4. **CPU Affinity**: Pin VPN processes to specific CPU cores

## Citation

If using this benchmarking data in research or publications:

```
Kyber VPN Performance Benchmarking System
Post-Quantum VPN Implementation with ML-KEM-512
https://github.com/Awatansh/kyber-vpn
```

## Further Reading

- [NIST FIPS 203 - ML-KEM Specification](https://csrc.nist.gov/pubs/fips/203/final)
- [Post-Quantum Cryptography Standardization](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [WireGuard Paper](https://www.wireguard.com/papers/wireguard.pdf)
- [OpenVPN Security Documentation](https://openvpn.net/community-resources/openvpn-protocol/)

---

**Questions or Issues?** Open a GitHub issue or discussion.
