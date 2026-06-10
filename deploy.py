import os
import paramiko

HOST = "195.250.30.247"
USER = "root"
PASSWORD = "IVvu1tx2fY16oNhg"
REMOTE = "/data/coolify/services/qw3rty-ai/app"

ADMIN_USER = "nothingmch69m10"
ADMIN_HASH = "$2b$12$SA89AXF.lSRhqyWFhfwmZ.g8WzEBjZLRlH3oP.NvWa6mUpf4CJWxe"
SESSION_SECRET = "10f2fe887bbe0079d5318ef9129f3a4bcaca91375788f2baeb0f6dafc2ebe9ef"
VAULT = "x7k9m2p4q8w3n6j1"

LOCAL = r"D:\qw3rty.ai"
FILES = [
    "server.js", "package.json", "Dockerfile",
    "public/index.html", "public/auth.html", "public/agent-console.html",
]

client = paramiko.SSHClient()
client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
client.connect(HOST, username=USER, password=PASSWORD, timeout=30)
client.exec_command(f"mkdir -p {REMOTE}/public")[1].read()
sftp = client.open_sftp()
for rel in FILES:
    sftp.put(os.path.join(LOCAL, rel.replace("/", os.sep)), f"{REMOTE}/{rel}")
sftp.close()

deploy = f"""set -e
cd {REMOTE}
docker build -t qw3rty-ai:latest .
docker rm -f qw3rty-ai 2>/dev/null || true
docker run -d \\
  --name qw3rty-ai \\
  --restart unless-stopped \\
  --network coolify \\
  -e NODE_ENV=production \\
  -e PORT=3000 \\
  -e ADMIN_USERNAME={ADMIN_USER} \\
  -e ADMIN_PASSWORD_HASH='{ADMIN_HASH}' \\
  -e SESSION_SECRET='{SESSION_SECRET}' \\
  -e COOKIE_DOMAIN=.qw3rty.ai \\
  -e AGENT_VAULT_PATH={VAULT} \\
  -l traefik.enable=true \\
  -l traefik.docker.network=coolify \\
  -l traefik.http.middlewares.gzip.compress=true \\
  -l traefik.http.middlewares.redirect-to-https.redirectscheme.scheme=https \\
  -l 'traefik.http.routers.qw3rty-http.rule=Host(`qw3rty.ai`) || Host(`www.qw3rty.ai`)' \\
  -l traefik.http.routers.qw3rty-http.entrypoints=http \\
  -l traefik.http.routers.qw3rty-http.middlewares=redirect-to-https \\
  -l traefik.http.routers.qw3rty-http.service=qw3rty \\
  -l 'traefik.http.routers.qw3rty-https.rule=Host(`qw3rty.ai`) || Host(`www.qw3rty.ai`)' \\
  -l traefik.http.routers.qw3rty-https.entrypoints=https \\
  -l traefik.http.routers.qw3rty-https.middlewares=gzip \\
  -l traefik.http.routers.qw3rty-https.tls=true \\
  -l traefik.http.routers.qw3rty-https.tls.certresolver=letsencrypt \\
  -l traefik.http.routers.qw3rty-https.service=qw3rty \\
  -l 'traefik.http.routers.qw3rty-agent-http.rule=Host(`agent.qw3rty.ai`)' \\
  -l traefik.http.routers.qw3rty-agent-http.entrypoints=http \\
  -l traefik.http.routers.qw3rty-agent-http.middlewares=redirect-to-https \\
  -l traefik.http.routers.qw3rty-agent-http.service=qw3rty \\
  -l 'traefik.http.routers.qw3rty-agent-https.rule=Host(`agent.qw3rty.ai`)' \\
  -l traefik.http.routers.qw3rty-agent-https.entrypoints=https \\
  -l traefik.http.routers.qw3rty-agent-https.middlewares=gzip \\
  -l traefik.http.routers.qw3rty-agent-https.tls=true \\
  -l traefik.http.routers.qw3rty-agent-https.tls.certresolver=letsencrypt \\
  -l traefik.http.routers.qw3rty-agent-https.service=qw3rty \\
  -l traefik.http.services.qw3rty.loadbalancer.server.port=3000 \\
  qw3rty-ai:latest
sleep 2
docker logs qw3rty-ai 2>&1 | tail -5
curl -sI -H 'Host: qw3rty.ai' http://127.0.0.1/auth | head -5
echo DEPLOY_OK
"""

_, stdout, stderr = client.exec_command(deploy, get_pty=True)
out = stdout.read().decode("utf-8", errors="replace")
print(out[-2500:])
client.close()
