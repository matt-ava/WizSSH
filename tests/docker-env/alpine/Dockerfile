FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

RUN apk add --no-cache openssh-server openssh-sftp-server doas bash

RUN adduser -D -s /bin/sh dev \
    && echo "dev:devpass" | chpasswd \
    && echo "permit persist dev as root" > /etc/doas.d/doas.conf

RUN ssh-keygen -A \
    && sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/#PubkeyAuthentication yes/PubkeyAuthentication yes/' /etc/ssh/sshd_config

RUN mkdir -p /opt/alpine-app \
    && printf 'API_TOKEN=ghp_TestSecretTokenAlpine0000000000000000\n' > /opt/alpine-app/.env \
    && printf 'service=alpine-worker\nmode=minimal\n' > /opt/alpine-app/app.conf \
    && chown -R dev:dev /opt/alpine-app \
    && chmod 600 /opt/alpine-app/.env

RUN printf '#!/bin/sh\nset -e\nif [ -f /tmp/keys/test_ed25519.pub ]; then\n  mkdir -p /home/dev/.ssh\n  cp /tmp/keys/test_ed25519.pub /home/dev/.ssh/authorized_keys\n  chown -R dev:dev /home/dev/.ssh\n  chmod 700 /home/dev/.ssh\n  chmod 600 /home/dev/.ssh/authorized_keys\nfi\nexec /usr/sbin/sshd -D -e\n' > /entrypoint.sh \
    && chmod +x /entrypoint.sh

EXPOSE 22
CMD ["/entrypoint.sh"]
