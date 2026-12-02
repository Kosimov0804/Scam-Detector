#!/usr/bin/env bash
# Creates the sandbox virtual machine ONCE (≈5 min, needs internet).
#   * downloads the official Ubuntu 24.04 minimal cloud image (~250 MB)
#   * creates a disk on top of it and a cloud-init seed with our analyzer
#   * boots it once to install python packages, then it powers itself off
# After this, use start_vm.sh (every start is a CLEAN copy: qemu -snapshot).
set -euo pipefail
cd "$(dirname "$0")"
IMG_URL="https://cloud-images.ubuntu.com/minimal/releases/noble/release/ubuntu-24.04-minimal-cloudimg-amd64.img"
mkdir -p images

command -v qemu-system-x86_64 >/dev/null || { echo "install qemu: sudo apt install qemu-system-x86 qemu-utils"; exit 1; }
command -v xorriso >/dev/null || { echo "install xorriso: sudo apt install xorriso"; exit 1; }
[ -w /dev/kvm ] || echo "WARNING: /dev/kvm not writable – VM will be very slow (sudo usermod -aG kvm \$USER, then re-login)"

if [ ! -f images/base.img ]; then
  echo "[1/4] downloading Ubuntu cloud image..."
  curl -L --fail -o images/base.img.part "$IMG_URL"
  mv images/base.img.part images/base.img
fi

echo "[2/4] creating VM disk..."
rm -f images/sandbox.qcow2
qemu-img create -q -f qcow2 -F qcow2 -b base.img images/sandbox.qcow2 8G

echo "[3/4] building cloud-init seed..."
# reuse the existing token on rebuilds so a running bot keeps working
if [ -n "${SANDBOX_TOKEN:-}" ]; then TOKEN="$SANDBOX_TOKEN"
elif [ -s .token ]; then TOKEN="$(cat .token)"
else TOKEN="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"; fi
echo -n "$TOKEN" > .token
chmod 600 .token
python3 make_seed.py images/seed "$TOKEN"
# OCR recognition model (PP-OCRv5 eslav: Latin + Cyrillic) goes on the seed disk, so the VM needs no model download
OCR_MODEL="$(ls ../../.venv/lib/python3*/site-packages/rapidocr/models/eslav_PP-OCRv5_rec_mobile.onnx 2>/dev/null | head -1)"
if [ -z "$OCR_MODEL" ]; then
  echo "downloading OCR model once on the host..."
  (cd ../.. && .venv/bin/python -c "import sys; sys.path.insert(0,'sandbox/analyzer'); import image_ocr; image_ocr._engine()")
  OCR_MODEL="$(ls ../../.venv/lib/python3*/site-packages/rapidocr/models/eslav_PP-OCRv5_rec_mobile.onnx | head -1)"
fi
mkdir -p images/seed/models && cp "$OCR_MODEL" images/seed/models/
xorriso -as mkisofs -quiet -output images/seed.iso -volid cidata -joliet -rock images/seed/user-data images/seed/meta-data \
  -graft-points models/=images/seed/models/

echo "[4/4] first boot: installing analyzer inside the VM (it powers off when done, up to ~10 min)..."
ACCEL="-enable-kvm -cpu host"; [ -w /dev/kvm ] || ACCEL=""
timeout 1200 qemu-system-x86_64 $ACCEL -m 2048 -smp 2 -nographic \
  -drive file=images/sandbox.qcow2,if=virtio,format=qcow2 \
  -drive file=images/seed.iso,media=cdrom,readonly=on \
  -nic user,model=virtio-net-pci \
  -serial file:images/provision.log -monitor none || true

if grep -q SANDBOX_SETUP_DONE images/provision.log; then
  grep -aq OCR_READY images/provision.log && echo "✅ screenshot OCR installed" || echo "⚠️  screenshot OCR not confirmed – see images/provision.log"
  echo "✅ sandbox VM ready. Start it with: sandbox/vm/start_vm.sh"
else
  echo "❌ provisioning did not finish – see sandbox/vm/images/provision.log"; exit 1
fi
