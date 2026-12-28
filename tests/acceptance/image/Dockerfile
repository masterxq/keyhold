# SPDX-License-Identifier: GPL-3.0-or-later
# Test bench: Debian testing with an unmodified Plasma Mobile session, systemd, a system bus and wallet clients.
FROM debian:testing AS clients
RUN apt-get update && apt-get install -y --no-install-recommends g++ cmake make pkgconf qt6-base-dev \
    libkf6wallet-dev qtkeychain-qt6-dev libsecret-1-dev libpam0g-dev
COPY clients /src
RUN cmake -S /src -B /build && cmake --build /build && DESTDIR=/out cmake --install /build

FROM debian:testing
ENV DEBIAN_FRONTEND=noninteractive
RUN printf 'path-exclude /usr/share/doc/*\npath-exclude /usr/share/man/*\n' > /etc/dpkg/dpkg.cfg.d/slim \
 && apt-get update && apt-get install -y --no-install-recommends \
    systemd systemd-sysv dbus dbus-user-session polkitd libpam-systemd libpam-kwallet5 passwd login locales \
    plasma-mobile plasma-workspace plasma-integration kwin-wayland kwin-style-breeze breeze-icon-theme \
    kwallet6 kwalletmanager libsecret-tools libkf6wallet6 libqt6keychain1 chromium \
    systemsettings plasma-settings sudo kdialog plasma-nm network-manager \
    qml6-module-org-kde-kirigami qml6-module-org-kde-breeze \
    python3 python3-pywayland python3-gi python3-dbus python3-pil python3-numpy python3-websocket python3-pytest \
    python3-pyqt6 python3-pyqt6.qtquick gir1.2-atspi-2.0 gir1.2-secret-1 at-spi2-core \
    plasma-wayland-protocols wayland-protocols libwayland-dev \
    fonts-noto-core fonts-dejavu-core procps psmisc strace gdb-minimal qdbus-qt6 \
 && sed -i 's/^# \(de_DE.UTF-8\|en_US.UTF-8\)/\1/' /etc/locale.gen && locale-gen \
 && rm -rf /var/lib/apt/lists/*
RUN apt-get update && apt-get install -y --no-install-recommends pkgconf && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /usr/local/lib/acceptance/fakeinput && touch /usr/local/lib/acceptance/fakeinput/__init__.py \
 && python3 -m pywayland.scanner -i /usr/share/wayland/wayland.xml /usr/share/plasma-wayland-protocols/fake-input.xml \
    -o /usr/local/lib/acceptance/fakeinput
COPY --from=clients /out/ /
COPY clients/make-wallet clients/wallet-dump clients/chromium-probe /usr/local/bin/
RUN useradd -m -u 1000 -s /bin/bash phone && echo 'phone:1234' | chpasswd \
 && systemctl mask getty@tty1.service console-getty.service systemd-udevd.service systemd-resolved.service \
    systemd-networkd.service systemd-timesyncd.service apt-daily.timer apt-daily-upgrade.timer \
    udisks2.service NetworkManager.service ModemManager.service upower.service wpa_supplicant.service \
 && systemctl --global mask pipewire.service pipewire.socket pipewire-pulse.service pipewire-pulse.socket \
    wireplumber.service filter-chain.service drkonqi-coredump-pickup.service plasma-ksplash.service \
    plasma-gmenudbusmenuproxy.service plasma-xembedsniproxy.service plasma-powerdevil.service plasma-ksmserver.service \
 && systemd-sysusers && usermod -aG sudo phone
COPY image/rootfs /
RUN chown -R phone: /home/phone && find / -xdev ! -type l -perm /022 ! -perm -1000 ! -path '/proc/*' ! -path '/sys/*' ! -path '/dev/*' -exec chmod go-w {} +
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
