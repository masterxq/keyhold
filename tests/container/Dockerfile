# Everything needed to build keyhold and to run its tests as root, away from the host.
FROM debian:testing
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
	build-essential cmake ninja-build pkgconf ccache \
	qt6-base-dev qt6-declarative-dev libkf6i18n-dev libcrypt-dev libsodium-dev libpam0g-dev libsystemd-dev \
	dbus python3 python3-dbus python3-gi python3-nacl gdb strace procps passwd systemd systemd-sysv libpam-modules libpam-runtime \
	debhelper dpkg-dev gettext lintian \
	&& rm -rf /var/lib/apt/lists/*
