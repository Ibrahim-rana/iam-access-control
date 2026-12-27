#!/usr/bin/env bash
# Creates and starts a throwaway Active Directory domain (Samba AD DC) for the lab.
# Run as root on Ubuntu:  apt-get install -y samba samba-ad-dc samba-ad-provision winbind ldb-tools
# LAB ONLY, on a machine that does not share files with Samba. The password below is public on purpose. Never reuse it.
set -euo pipefail
LAB=${LAB_DIR:-/var/lib/iam-lab}
export ADMIN_PASSWORD=${ADMIN_PASSWORD:-Lab-Only-Passw0rd!}

# Stop the previous lab domain, and only that one.
[ -f "$LAB.pid" ] && kill -- "-$(cat "$LAB.pid")" 2>/dev/null && sleep 2 || true
# Ubuntu starts ordinary file sharing when Samba is installed, and it holds the ports a domain needs.
systemctl stop smbd nmbd winbind samba-ad-dc >/dev/null 2>&1 || true
# Ubuntu ties Samba's tools to its own Python version, so find the one that can load them.
for PY in /usr/bin/python3 /usr/bin/python3.1[0-9]; do "$PY" -c "import samba" 2>/dev/null && break; done
rm -rf "$LAB" && mkdir -p "$LAB"
"$PY" /usr/bin/samba-tool domain provision --realm=EXAMPLEBANK.LAB --domain=EXAMPLEBANK \
  --server-role=dc --dns-backend=SAMBA_INTERNAL --host-name=dc1 --host-ip=127.0.0.1 \
  --adminpass="$ADMIN_PASSWORD" --targetdir="$LAB" --use-rfc2307 >"$LAB.log" 2>&1 \
  || { tail -20 "$LAB.log"; exit 1; }

# Listen on this machine only, because the password is public. The lab does not need Samba's DNS server.
sed -i '/^\[global\]/a\	interfaces = lo\n	bind interfaces only = yes\n	server services = -dns, -dnsupdate' "$LAB/etc/smb.conf"

# Issue a lab certificate, so clients can check the server's identity properly.
TLS="$LAB/private/tls"; mkdir -p "$TLS"; chmod 700 "$TLS"
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=Example Bank Lab CA" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$TLS/ca-key.pem" -out "$TLS/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=dc1.examplebank.lab" \
  -keyout "$TLS/key.pem" -out "$TLS/dc.csr" 2>/dev/null
openssl x509 -req -in "$TLS/dc.csr" -CA "$TLS/ca.pem" -CAkey "$TLS/ca-key.pem" -CAcreateserial -days 365 \
  -extfile <(printf "subjectAltName=DNS:dc1.examplebank.lab\nextendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid") \
  -out "$TLS/cert.pem" 2>/dev/null
chmod 600 "$TLS"/*key.pem
setsid samba --configfile="$LAB/etc/smb.conf" --foreground --no-process-group >>"$LAB.log" 2>&1 </dev/null &
echo $! >"$LAB.pid"

for _ in $(seq 60); do
  [ -f "$LAB/private/tls/ca.pem" ] && (exec 3<>/dev/tcp/127.0.0.1/636) 2>/dev/null && break
  sleep 1
done
(exec 3<>/dev/tcp/127.0.0.1/636) 2>/dev/null || { echo "Domain controller did not start"; tail -30 "$LAB.log"; exit 1; }
cp "$LAB/private/tls/ca.pem" /tmp/iam-lab-ca.pem && chmod 644 /tmp/iam-lab-ca.pem
echo "Domain EXAMPLEBANK.LAB is running on ldaps://127.0.0.1:636"
