# WizSSH Local Docker SSH Test Environment

Provides three isolated localhost-only SSH targets for integration testing:

| Service | Port | User / Password | Purpose |
| :--- | :--- | :--- | :--- |
| `ubuntu-ssh` | `127.0.0.1:2221` | `dev` / `devpass` | Full Linux + `sudo`, root-owned `/etc/nginx/sites-available/app.conf`, symlinks, logs, `.env` secret fixture |
| `alpine-ssh` | `127.0.0.1:2222` | `dev` / `devpass` | Minimal BusyBox / Alpine + `doas` edge cases |
| `sftp-only` | `127.0.0.1:2223` | `sftpuser` / `sftppass` | Chrooted `internal-sftp` (no `exec` channel) to test graceful SFTP-only mode |

## Usage

Generate an ephemeral test keypair (gitignored) and start the containers:

```powershell
# PowerShell
mkdir -Force tests/docker-env/keys
ssh-keygen -t ed25519 -N '""' -f tests/docker-env/keys/test_ed25519
docker compose -f tests/docker-env/docker-compose.yml up -d --build
```

Stop and clean up:

```powershell
docker compose -f tests/docker-env/docker-compose.yml down
```
