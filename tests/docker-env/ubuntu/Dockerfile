FROM ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    sudo \
    ca-certificates \
    curl \
    jq \
    && rm -rf /var/lib/apt/lists/*

# Create non-root operator user with sudo access (password: devpass)
RUN useradd -m -s /bin/bash dev \
    && echo "dev:devpass" | chpasswd \
    && usermod -aG sudo dev

# Configure sshd
RUN mkdir -p /var/run/sshd \
    && sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/#PubkeyAuthentication yes/PubkeyAuthentication yes/' /etc/ssh/sshd_config

# Seed realistic filesystem fixtures (root-owned nginx config, symlinks, logs, secrets)
RUN mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled /var/log/nginx /opt/myapp \
    && printf 'server {\n    listen 80;\n    server_name app.example.local;\n    location / {\n        proxy_pass http://127.0.0.1:8080;\n    }\n}\n' \
       > /etc/nginx/sites-available/app.conf \
    && ln -s /etc/nginx/sites-available/app.conf /etc/nginx/sites-enabled/app.conf \
    && printf '2026-11-23 12:00:01 [error] 42#42: *1 connect() failed (111: Connection refused) while connecting to upstream\n2026-11-23 12:00:05 [warn] 42#42: *2 upstream server temporarily disabled\n' \
       > /var/log/nginx/error.log \
    && printf 'DATABASE_URL=postgres://admin:super_secret_password@db.internal:5432/prod\nSTRIPE_SECRET_KEY=sk_live_TEST_ONLY_DO_NOT_LEAK_123456\n' \
       > /opt/myapp/.env \
    && printf 'services:\n  api:\n    image: nginx:alpine\n    ports:\n      - "8080:80"\n' \
       > /opt/myapp/docker-compose.yml \
    && chown -R dev:dev /opt/myapp \
    && chmod 600 /opt/myapp/.env \
    && printf 'Hello from WizSSH Ubuntu test container.\n' > /home/dev/notes.txt \
    && chown dev:dev /home/dev/notes.txt

# Entrypoint installs mounted public key if present, then launches sshd
RUN printf '#!/bin/sh\nset -e\nif [ -f /tmp/keys/test_ed25519.pub ]; then\n  mkdir -p /home/dev/.ssh\n  cp /tmp/keys/test_ed25519.pub /home/dev/.ssh/authorized_keys\n  chown -R dev:dev /home/dev/.ssh\n  chmod 700 /home/dev/.ssh\n  chmod 600 /home/dev/.ssh/authorized_keys\nfi\nexec /usr/sbin/sshd -D -e\n' > /entrypoint.sh \
    && chmod +x /entrypoint.sh

EXPOSE 22
CMD ["/entrypoint.sh"]
