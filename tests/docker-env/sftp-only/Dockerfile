FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

RUN apk add --no-cache openssh-server openssh-sftp-server

RUN adduser -D -s /sbin/nologin sftpuser \
    && echo "sftpuser:sftppass" | chpasswd \
    && mkdir -p /srv/sftp/uploads \
    && chown root:root /srv/sftp \
    && chmod 755 /srv/sftp \
    && chown sftpuser:sftpuser /srv/sftp/uploads \
    && printf 'SFTP-only fixture file (exec channel disabled).\n' > /srv/sftp/uploads/readme.txt \
    && chown sftpuser:sftpuser /srv/sftp/uploads/readme.txt

RUN ssh-keygen -A \
    && printf '\nPasswordAuthentication yes\nPubkeyAuthentication yes\nSubsystem sftp internal-sftp\nMatch User sftpuser\n    ChrootDirectory /srv/sftp\n    ForceCommand internal-sftp\n    AllowTcpForwarding no\n    X11Forwarding no\n' >> /etc/ssh/sshd_config

RUN printf '#!/bin/sh\nset -e\nif [ -f /tmp/keys/test_ed25519.pub ]; then\n  mkdir -p /home/sftpuser/.ssh\n  cp /tmp/keys/test_ed25519.pub /home/sftpuser/.ssh/authorized_keys\n  chown -R sftpuser:sftpuser /home/sftpuser/.ssh\n  chmod 700 /home/sftpuser/.ssh\n  chmod 600 /home/sftpuser/.ssh/authorized_keys\nfi\nexec /usr/sbin/sshd -D -e\n' > /entrypoint.sh \
    && chmod +x /entrypoint.sh

EXPOSE 22
CMD ["/entrypoint.sh"]
