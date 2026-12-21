FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y \
    openssh-server sudo ufw net-tools iproute2 cron nano vim \
    && rm -rf /var/lib/apt/lists/*

# Setup simulasi celah hardening ringan untuk latihan lokal
RUN useradd -m -s /bin/bash peserta && echo "peserta:lks2026" | chpasswd \
    && useradd -m -s /bin/bash magang && echo "magang:magang123" | chpasswd \
    && echo "magang ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers \
    && sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config \
    && echo "* * * * * root /tmp/.hidden_backup.sh" >> /etc/crontab \
    && echo "#!/bin/sh\n# Simulasi script mencurigakan\n" > /tmp/.hidden_backup.sh \
    && chmod 777 /tmp/.hidden_backup.sh

WORKDIR /root
CMD ["/bin/bash"]
