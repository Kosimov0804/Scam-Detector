#!/usr/bin/env bash
# Stops the VM. Because it runs with -snapshot, everything that happened inside is discarded.
cd "$(dirname "$0")"
if [ -f images/vm.pid ] && kill -0 "$(cat images/vm.pid)" 2>/dev/null; then
  kill "$(cat images/vm.pid)" && rm -f images/vm.pid && echo "sandbox VM stopped (state discarded)"
else
  echo "VM not running"
fi
