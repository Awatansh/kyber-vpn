#!/bin/bash
# Install all dependencies needed for Kyber VPN benchmarking

echo "==============================================="
echo "Kyber VPN - Dependency Installation"
echo "==============================================="
echo ""

# Check if virtual environment exists
if [ ! -f "./bin/activate" ]; then
    echo "⚠ Virtual environment not found. Creating..."
    python3 -m venv .
fi

echo "Activating virtual environment..."
source ./bin/activate

echo ""
echo "[1/3] Installing core VPN dependencies..."
pip install -q cryptography || { echo "✗ Failed to install cryptography"; exit 1; }
echo "✓ cryptography installed"

echo ""
echo "[2/3] Installing post-quantum cryptography..."
pip install -q liboqs-python || { echo "⚠ liboqs-python install failed (optional)"; }
if python3 -c "import oqs" 2>/dev/null; then
    echo "✓ liboqs-python installed (ML-KEM enabled)"
else
    echo "⚠ liboqs-python not available (will use pre-shared key mode)"
fi

echo ""
echo "[3/3] Installing benchmarking tools..."
pip install -q matplotlib numpy || { echo "⚠ matplotlib/numpy install failed (benchmarks will be skipped)"; }
if python3 -c "import matplotlib, numpy" 2>/dev/null; then
    echo "✓ matplotlib and numpy installed (benchmarks enabled)"
else
    echo "⚠ matplotlib/numpy not available (install manually for benchmarks)"
fi

echo ""
echo "==============================================="
echo "✓ Installation Complete!"
echo "==============================================="
echo ""
echo "Next steps:"
echo "  1. Start VPN:      sudo bash run_vpn.sh"
echo "  2. Run tests:      sudo bash test_vpn.sh"
echo "  3. Generate charts: python3 generate_benchmarks.py"
echo ""
echo "Note: VPN requires sudo for TUN device access"
echo ""
