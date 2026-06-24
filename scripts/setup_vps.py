import os
import sys
import paramiko

# Fix Windows console unicode printing crash
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

VPS_IP = "195.250.30.247"
VPS_USER = "root"
VPS_PASS = "IVvu1tx2fY16oNhg"
TARGET_DIR = "/opt/qw3rty.ai"

def run_ssh_command(ssh, command):
    print(f"\n[VPS] Running: {command}")
    stdin, stdout, stderr = ssh.exec_command(command)
    
    # Wait for the command to finish
    exit_status = stdout.channel.recv_exit_status()
    
    out_lines = stdout.read().decode('utf-8', errors='replace').strip()
    err_lines = stderr.read().decode('utf-8', errors='replace').strip()
    
    if out_lines:
        print(f"[VPS STDOUT]:\n{out_lines}")
    if err_lines:
        print(f"[VPS STDERR]:\n{err_lines}")
        
    print(f"[VPS] Exit Status: {exit_status}")
    return exit_status == 0, out_lines

def upload_directory_sftp(sftp, local_dir, remote_dir):
    print(f"\nUploading local directory {local_dir} to remote {remote_dir}...")
    # Create remote root directory if not exists
    try:
        sftp.mkdir(remote_dir)
    except IOError:
        pass # Directory already exists
        
    for root, dirs, files in os.walk(local_dir):
        # Ignore git, node_modules, and cache files
        if '.git' in root or 'node_modules' in root or '.gemini' in root or 'brain' in root:
            continue
            
        # Calculate relative path
        rel_path = os.path.relpath(root, local_dir)
        if rel_path == '.':
            rem_root = remote_dir
        else:
            rem_root = os.path.join(remote_dir, rel_path).replace('\\', '/')
            try:
                sftp.mkdir(rem_root)
            except IOError:
                pass
                
        for file in files:
            # Skip local secrets .env file
            if file == '.env':
                continue
                
            local_file = os.path.join(root, file)
            remote_file = os.path.join(rem_root, file).replace('\\', '/')
            print(f"Uploading: {local_file} ➔ {remote_file}")
            sftp.put(local_file, remote_file)

def main():
    print("Initiating SSH connection to VPS...")
    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    
    try:
        ssh.connect(VPS_IP, username=VPS_USER, password=VPS_PASS, timeout=15)
        print("SSH Connection successful!")
        
        # 1. Install Git, Docker, Python dependencies on VPS if missing
        print("\nChecking required packages on VPS...")
        run_ssh_command(ssh, "apt-get update -y")
        run_ssh_command(ssh, "apt-get install -y git python3-pip python3-venv")
        
        # 2. Create the target deployment directory on the VPS
        run_ssh_command(ssh, f"mkdir -p {TARGET_DIR}")

        # 3. Open SFTP session to upload files
        sftp = ssh.open_sftp()
        local_project_path = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        upload_directory_sftp(sftp, local_project_path, TARGET_DIR)
        sftp.close()
        print("SFTP upload finished successfully!")

        # 4. Write env file on VPS
        print("\nWriting environment configuration on VPS...")
        env_content = """NODE_ENV=production
PORT=3000

# PostgreSQL Configuration
DB_HOST=127.0.0.1
DB_PORT=5432
DB_NAME=qw3rty_prod
DB_USER=qw3rty_admin
DB_PASSWORD=super_secure_pass_2026

# Qdrant Vector DB Configuration
QDRANT_HOST=127.0.0.1
QDRANT_PORT=6333

# Google OAuth Credentials
GOOGLE_CLIENT_ID=866110226694-fbd5kmnhl4ual5h3i32llu7p9dmvpask.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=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

# GitHub OAuth Credentials
GITHUB_CLIENT_ID=Ov23li3yiQMM6sruN0T6
GITHUB_CLIENT_SECRET=ec45ada5d9abd7d58c887e8bfba9b5d193cfc0e9

# Security Configuration
JWT_SECRET=super_jwt_secret_key_2026
"""
        escaped_env = env_content.replace('$', '\\$')
        run_ssh_command(ssh, f"echo '{escaped_env}' > {TARGET_DIR}/.env")

        # 5. Spin up Docker containers
        print("\nStarting database services (PostgreSQL and Qdrant) via Docker Compose...")
        # Restart containers to ensure no locks are held on database folders (resolves RocksDB 500 errors)
        success, _ = run_ssh_command(ssh, f"cd {TARGET_DIR} && docker compose down && docker compose up -d --build")
        if not success:
            print("docker compose command failed. Retrying with legacy docker-compose...")
            run_ssh_command(ssh, f"cd {TARGET_DIR} && docker-compose down && docker-compose up -d --build")
            
        # 6. Check if containers are running
        run_ssh_command(ssh, "docker ps")

        # 7. Create virtual environment and install packages inside it
        print("\nCreating Python virtual environment on VPS...")
        run_ssh_command(ssh, f"python3 -m venv {TARGET_DIR}/venv")
        
        print("\nInstalling python packages inside venv...")
        run_ssh_command(ssh, f"{TARGET_DIR}/venv/bin/pip install psycopg2-binary qdrant-client python-dotenv")

        # 8. Initialize schemas & collections on VPS using venv python (clearing all previous user data)
        print("\nInitializing database tables and vector store collections...")
        run_ssh_command(ssh, f"{TARGET_DIR}/venv/bin/python {TARGET_DIR}/scripts/clear_databases.py")

        # 9. Run authentication & security tests on VPS
        print("\nRunning database authentication and security test suite on VPS...")
        success, _ = run_ssh_command(ssh, f"{TARGET_DIR}/venv/bin/python {TARGET_DIR}/scripts/test_auth.py")
        if not success:
            print("Authentication test suite failed!", file=sys.stderr)
            sys.exit(1)

        print("\nVPS Deployment, database initialization, and security test suite completed successfully! 🚀")
        
    except Exception as e:
        print(f"Error during VPS deployment: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        ssh.close()

if __name__ == "__main__":
    main()
