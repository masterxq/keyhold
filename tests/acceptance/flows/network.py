# SPDX-License-Identifier: GPL-3.0-or-later
"""F5 and F2 for networks: their passwords belong to the system, so that the phone is online before the first PIN."""
import time

from case import case, expect, ok, wait_until
from phone import Failure

UUID = "3f0c5a52-6a1c-4b8e-9d3a-0d6b1a2c3e4f"
PASSWORD = "radio waves"
NETWORK = ["printf 'polkit.addRule(function(a, s) { if (a.id.indexOf(\"org.freedesktop.NetworkManager.settings.modify.own\") == 0) return"
           " polkit.Result.YES; });' > /etc/polkit-1/rules.d/10-seat.rules",  # as for the active session of a phone
           "systemctl unmask NetworkManager.service", "systemctl enable --now NetworkManager.service",
           "nmcli connection add type wifi con-name home connection.uuid %s ifname '*' ssid home wifi-sec.key-mgmt wpa-psk"
           " wifi-sec.psk-flags 1 connection.permissions user:phone" % UUID,
           "nmcli connection add type vpn con-name work vpn-type openvpn connection.uuid %s ifname '*'"
           " vpn.data 'password-flags=1,remote=vpn.example' 2>/dev/null || true" % UUID.replace("3f0c", "4f0c")]


def known(p):
    return p.root("nmcli -s -g 802-11-wireless-security.psk connection show %s" % UUID, check=False).stdout.strip()


@case("F5-wifi", "A stored password of a wireless network moves out of the wallet; from then on it is there before the first PIN",
      ["wifi-stays-in-wallet"], seconds=100)
def wifi(bench):
    p = bench.unlocked_phone(prepare=NETWORK)
    ok(p.start("/acceptance/clients/wifi-secret store %s '%s'" % (UUID, PASSWORD)), "bench: plasma-nm's entry is in the wallet", 20)
    time.sleep(6)
    p.reboot()
    p.unlock()
    wait_until(lambda: known(p) == PASSWORD, 20, 1, "after the update the system has the password")
    time.sleep(6)
    p.reboot()
    if not p.locked():
        raise Failure("bench: the phone is not locked")
    expect(known(p) == PASSWORD, "the network is usable before the first PIN")
    flags = p.root("nmcli -g 802-11-wireless-security.psk-flags connection show %s" % UUID).stdout.strip()
    expect(flags.startswith("0"), "NetworkManager keeps it itself and asks nobody", flags)
    p.unlock()
    p.expect_calm()
