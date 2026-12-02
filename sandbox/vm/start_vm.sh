#!/usr/bin/env bash
# Starts the sandbox VM in the background.
#   -snapshot : every write inside the VM is thrown away on shutdown, so each
#               start is a factory-clean machine (restart = "reset to clean")
#   network   : QEMU user-mode NAT; only port 8088 is forwarded, and only on
#               127.0.0.1 of the host. No shared folders, no USB, no display.
set -euo pipefail
cd "$(dirname "$0")"
[ -f images/sandbox.qcow2 ] || { echo "run sandbox/vm/create_vm.sh first"; exit 1; }
if [ -f images/vm.pid ] && kill -0 "$(cat images/vm.pid)" 2>/dev/null; then echo "VM already running"; exit 0; fi
PORT="${SANDBOX_PORT:-8088}"
ACCEL="-enable-kvm -cpu host"; [ -w /dev/kvm ] || ACCEL=""
qemu-system-x86_64 $ACCEL -m 2048 -smp 2 -snapshot \
  -drive file=images/sandbox.qcow2,if=virtio,format=qcow2 \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:${PORT}-:8088 \
  -display none -serial file:images/console.log -monitor none \
  -daemonize -pidfile images/vm.pid
echo -n "booting sandbox VM"
for i in $(seq 1 90); do
  if curl -s -m 2 "http://127.0.0.1:${PORT}/health" | grep -q '"ok"'; then echo " ✅ ready on 127.0.0.1:${PORT}"; exit 0; fi
  echo -n "."; sleep 2
done
echo " ❌ not responding – see sandbox/vm/images/console.log"; exit 1
