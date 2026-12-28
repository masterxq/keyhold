# SPDX-License-Identifier: GPL-3.0-or-later
"""F5 and F2 for networks: their passwords belong to the system, so that the phone is online before the first PIN."""
import time

from case import case, expect, ok, wait_until
from phone import Failure

UUID = "3f0c5a52-6a1c-4b8e-9d3a-0d6b1a2c3e4f"
PASSWORD = "radio waves"
NETWORK = ["printf 'polkit.addRule(function(a, s) { if (a.id.indexOf(\"org.freedesktop.NetworkManager.settings.modify.own\") == 0"
           " || a.id == \"org.freedesktop.NetworkManager.network-control\") return"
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


OTHERS = {  # connection: how it is made, the setting with the password, its name in the setting, the password
    "office": ("type wifi ifname '*' ssid office wifi-sec.key-mgmt wpa-eap 802-1x.eap peap 802-1x.identity anna"
               " 802-1x.phase2-auth mschapv2 802-1x.password-flags 1 connection.permissions user:phone", "802-1x", "password", "eap secret"),
    "old": ("type wifi ifname '*' ssid old wifi-sec.key-mgmt none wifi-sec.wep-key-flags 1 connection.permissions user:phone",
            "802-11-wireless-security", "wep-key0", "abcde"),
    "mobile": ("type gsm ifname '*' apn internet gsm.username anna gsm.password-flags 1", "gsm", "password", "apn secret"),
    "work": ("type vpn ifname '*' vpn-type openvpn vpn.data 'password-flags=1,remote=vpn.example'", "vpn", "password", "vpn secret"),
}


def uuid(name):
    return UUID.replace("3f0c5a52", "%08x" % (0x5f0c0000 + list(OTHERS).index(name)))


def stored(p, name):
    """The password as NetworkManager itself has it on its disk."""
    text = p.root("cat /etc/NetworkManager/system-connections/%s.nmconnection" % name).stdout
    return OTHERS[name][3] in text


@case("F5-networks", "Passwords of enterprise, WEP and mobile networks move out of the wallet, that of a VPN stays; the first PIN comes late",
      ["wifi-stays-in-wallet", "vpn-leaves-wallet"], seconds=160)
def networks(bench):
    p = bench.unlocked_phone(prepare=NETWORK[:3] + [
        "sed -i 's/settings.modify.own/settings.modify/' /etc/polkit-1/rules.d/10-seat.rules",  # as for the groups of a phone's user
        "systemctl restart NetworkManager.service"] + [
        "nmcli connection add con-name %s connection.uuid %s %s" % (name, uuid(name), how[0]) for name, how in OTHERS.items()])
    for name, (_, setting, key, password) in OTHERS.items():
        expect(not stored(p, name), "bench: the password of %s is only in the wallet" % name)
        ok(p.start("/acceptance/clients/wifi-secret store-new %s %s %s '%s'" % (uuid(name), setting, key, password)),
           "bench: the entry of %s is in the wallet" % name, 20)
    time.sleep(6)
    p.reboot()
    time.sleep(40)  # longer than a call on the bus takes
    p.unlock()
    for name in ("office", "old", "mobile"):
        wait_until(lambda: stored(p, name), 20, 1, "the system has the password of %s" % name)
    time.sleep(3)
    expect(not stored(p, "work"), "the password of the VPN is not in a file of the system")
    entry = ok(p.start("/acceptance/clients/wifi-secret read-new %s vpn" % uuid("work")), "the wallet still has an entry for the VPN", 20)
    expect(entry["secrets"] == {"password": "vpn secret"}, "with its password", entry)
    p.expect_calm()
