"""
Builds the cloud-init seed (user-data + meta-data) for the sandbox VM.

The analyzer source code is EMBEDDED into user-data (base64), so the VM
needs no shared folder with the host — there is no path from the VM back to
your files.

Usage: python3 make_seed.py <out_dir> <token>
"""
import base64
import gzip
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ANALYZER = HERE.parent / "analyzer"
out, token = pathlib.Path(sys.argv[1]), sys.argv[2]
out.mkdir(parents=True, exist_ok=True)


def b64gz(p: pathlib.Path) -> str:
    return base64.b64encode(gzip.compress(p.read_bytes())).decode()


files = ""
for f in sorted(ANALYZER.glob("*.py")):
    files += f"""  - path: /opt/sandbox/{f.name}
    encoding: gz+b64
    permissions: '0644'
    content: {b64gz(f)}
"""

user_data = f"""#cloud-config
hostname: sandbox-vm
ssh_pwauth: false
disable_root: true
users:
  - name: analyst
    shell: /usr/sbin/nologin
    lock_passwd: true
    no_create_home: true
    system: true
package_update: true
packages:
  - python3-venv
  - nftables
write_files:
{files}  - path: /etc/systemd/system/sandbox.service
    permissions: '0644'
    content: |
      [Unit]
      Description=Telegram spam detector - sandbox analyzer
      After=network-online.target nftables.service
      [Service]
      User=analyst
      Environment=SANDBOX_TOKEN={token}
      Environment=SANDBOX_PORT=8088
      ExecStart=/opt/sandbox/venv/bin/python /opt/sandbox/server.py
      Restart=always
      # extra hardening of the analyzer process itself
      NoNewPrivileges=yes
      PrivateTmp=yes
      ProtectSystem=strict
      ProtectHome=yes
      MemoryMax=1500M
      [Install]
      WantedBy=multi-user.target
  - path: /etc/nftables.conf
    permissions: '0644'
    content: |
      #!/usr/sbin/nft -f
      flush ruleset
      # The VM may reach the INTERNET (to inspect links) but NOT the host
      # (10.0.2.2 = your laptop) or any private network.
      table inet sandbox {{
        chain output {{
          type filter hook output priority 0; policy accept;
          ct state established,related accept
          oif lo accept
          ip daddr 10.0.2.3 udp dport 53 accept
          ip daddr 10.0.2.3 tcp dport 53 accept
          ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 }} drop
        }}
      }}
runcmd:
  - python3 -m venv /opt/sandbox/venv
  - /opt/sandbox/venv/bin/pip install --no-cache-dir requests pefile androguard pillow numpy rapidocr onnxruntime
  - mkdir -p /mnt/seed && mount -o ro LABEL=cidata /mnt/seed && cp /mnt/seed/models/*.onnx /opt/sandbox/venv/lib/python3*/site-packages/rapidocr/models/ ; umount /mnt/seed
  - cd /opt/sandbox && /opt/sandbox/venv/bin/python -c "import image_ocr; image_ocr._engine(); print('OCR_READY')" > /dev/ttyS0 2>&1
  - chown -R root:root /opt/sandbox && chmod -R a+rX /opt/sandbox
  - systemctl enable nftables && systemctl restart nftables
  - systemctl daemon-reload && systemctl enable sandbox.service
  - echo SANDBOX_SETUP_DONE > /dev/ttyS0
power_state:
  mode: poweroff
  message: sandbox provisioning finished
  timeout: 30
  condition: true
"""
(out / "user-data").write_text(user_data)
(out / "meta-data").write_text("instance-id: tg-sandbox-1\nlocal-hostname: sandbox-vm\n")
print("seed written to", out)
