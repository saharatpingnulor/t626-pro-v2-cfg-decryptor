#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
romfile_extract.py
==================
ถอดรหัสไฟล์ romfile.cfg ที่ขึ้นต้นด้วย "AES:"
แล้วส่งออกข้อมูลเป็นตาราง (หมวด | รายการ | ค่า/สถานะ)

ทดสอบกับอุปกรณ์เพียงรุ่นเดียวเท่านั้น ยังไม่ได้ทดสอบกับรุ่นอื่น

รองรับ:
  - Format ใหม่  : "AES:" + IV(16) + AES-256-CBC/PKCS#7
                   key = MD5(MAC+SN) || MD5(SN+MAC)
  - Format เก่า  : 6-byte stride inversion + scrambled Base64

ตัวอย่างการใช้:
  python3 romfile_extract.py romfile.cfg \
      --mac F0:62:48:43:C5:FA --sn T3THD1F8A29B \
      --format all -o report

ผลลัพธ์ (ค่าเริ่มต้นคือ HTML):
  report.html  ตารางค้นหาได้ในตัว ไฟล์เดียวจบ
  report.csv / report.md / report.xlsx  (เลือกด้วย --format, xlsx ถ้ามี openpyxl)

License: MIT
"""

import argparse
import base64
import csv
import hashlib
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from html import escape as html_escape
from pathlib import Path

__version__ = "1.0.0"

# ----------------------------------------------------------------------------
# 1) ถอดรหัส
# ----------------------------------------------------------------------------

# ตาราง Base64 แบบสลับของ firmware รุ่นเก่า (v1)
CUSTOM_ALPHA = b"edcbaZYXWVUTSRQPONMLKJIHGFEDCBA+9876543210zyxwvutsrqponmlkjihgf/"
STD_ALPHA    = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
TRANS_TABLE  = bytes.maketrans(CUSTOM_ALPHA, STD_ALPHA)


def clean_mac(mac: str) -> str:
    return re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()


def derive_key(mac_clean: str, sn_clean: str) -> bytes:
    """AES-256 key = MD5(mac+sn) || MD5(sn+mac)"""
    h1 = hashlib.md5((mac_clean + sn_clean).encode()).digest()
    h2 = hashlib.md5((sn_clean + mac_clean).encode()).digest()
    return h1 + h2


def _unpad_pkcs7(data: bytes) -> bytes:
    if not data:
        return data
    n = data[-1]
    if 1 <= n <= 16 and data.endswith(bytes([n]) * n):
        return data[:-n]
    return data


def aes256_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """ลอง cryptography -> pycryptodome -> openssl CLI"""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return _unpad_pkcs7(dec.update(data) + dec.finalize())
    except ImportError:
        pass

    try:
        from Crypto.Cipher import AES
        return _unpad_pkcs7(AES.new(key, AES.MODE_CBC, iv).decrypt(data))
    except ImportError:
        pass

    openssl = shutil.which("openssl")
    if not openssl:
        raise RuntimeError(
            "ต้องมีอย่างใดอย่างหนึ่ง: python-cryptography, pycryptodome หรือ openssl"
        )
    res = subprocess.run(
        [openssl, "enc", "-aes-256-cbc", "-d", "-nopad",
         "-K", key.hex(), "-iv", iv.hex()],
        input=data, capture_output=True,
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode("utf-8", "replace").strip())
    return _unpad_pkcs7(res.stdout)


def looks_like_xml(data: bytes) -> bool:
    head = data[:256].lstrip(b"\xef\xbb\xbf \t\r\n")
    return head.startswith(b"<?xml") or head.startswith(b"<ROMFILE")


def decode_v2(raw: bytes, mac: str, sn: str) -> tuple[str, str, str]:
    if len(raw) < 36 or raw[:4] != b"AES:":
        raise ValueError("ไม่ใช่ format 'AES:' (อาจเป็น v1 หรือไฟล์อื่น)")
    iv, ct = raw[4:20], raw[20:]
    if len(ct) % 16:
        raise ValueError("ขนาด ciphertext ไม่ถูกต้อง")

    mac_clean = clean_mac(mac)
    sn_clean = (sn or "").strip() or "T3THAB112233"

    for m in dict.fromkeys((mac_clean, mac_clean.lower())):
        for s in dict.fromkeys((sn_clean, sn_clean.upper(), sn_clean.lower())):
            key = derive_key(m, s)
            try:
                pt = aes256_cbc_decrypt(key, iv, ct)
            except Exception:
                continue
            if looks_like_xml(pt):
                return pt.decode("utf-8", "replace"), m, s

    raise ValueError(
        "ถอดรหัสไม่สำเร็จ — ตรวจ MAC และ SN ให้ตรงกับเครื่อง "
        "(MAC ไม่มี ':' ก็ได้, SN ว่างจะใช้ค่า default T3THAB112233)"
    )


def decode_v1(raw: bytes) -> str:
    """ถอด format เก่า: 6-byte stride inversion + scrambled Base64"""
    buf = bytearray(raw)
    r1, r8, r4 = 0, 3, len(buf)
    while r1 < r4:
        if r1 % 9 == 0:
            buf[r1] = (~(buf[r1] ^ 0x75)) & 0xFF
            if r8 < r4:
                buf[r1 + 1] = (~(buf[r1 + 1] ^ 0x7B)) & 0xFF
                buf[r1 + 3] = (~(buf[r1 + 3] ^ 0x77)) & 0xFF
        elif r1 % 12 == 0:
            buf[r1] = (~(buf[r1] ^ 0x53)) & 0xFF
            if r8 < r4:
                buf[r1 + 1] = (~(buf[r1 + 1] ^ 0x77)) & 0xFF
                buf[r1 + 3] = (~(buf[r1 + 3] ^ 0x5B)) & 0xFF
        r1 += 6
        r8 += 6

    b64 = bytes(buf).translate(TRANS_TABLE)
    b64 += b"=" * ((4 - len(b64) % 4) % 4)
    return base64.b64decode(b64).decode("latin-1", errors="replace")


# ----------------------------------------------------------------------------
# 2) helper อ่าน XML
# ----------------------------------------------------------------------------

def sanitize_xml(xml_text: str) -> str:
    """XML ของ firmware มี attribute ที่ขึ้นต้นด้วยตัวเลข เช่น 11nMode / 11acMode
    ซึ่ง XML มาตรฐานไม่อนุญาต จึงเติม '_' ข้างหน้าเพื่อให้ ElementTree parse ได้"""
    return re.sub(r'(?<=\s)(\d[\w.:-]*)="', r'_\1="', xml_text)


def attr(el, name: str, default: str = "") -> str:
    if el is None:
        return default
    return (el.get(name) or default).strip()


def child(el, path: str):
    return el.find(path) if el is not None else None


def numbered_entries(el, prefix: str = "Entry"):
    if el is None:
        return []
    pat = re.compile(rf"^{re.escape(prefix)}\d+$")
    return [c for c in list(el) if pat.match(c.tag)]


def yesno(v: str) -> str:
    return {"1": "เปิด", "0": "ปิด", "yes": "เปิด", "no": "ปิด",
            "true": "เปิด", "false": "ปิด"}.get(str(v).lower(), v)


def hidden_mark(v: str) -> str:
    return "ซ่อน" if str(v) == "1" else "ไม่ซ่อน"


# ----------------------------------------------------------------------------
# 3) สร้างตาราง
# ----------------------------------------------------------------------------

class Table:
    def __init__(self):
        self.rows = []          # (category, item, value) ; cat row = (cat, None, None)

    def cat(self, name: str):
        self.rows.append((name, None, None))

    def row(self, item: str, value):
        if value is None or str(value).strip() == "":
            value = "—"
        self.rows.append((None, item, str(value)))

    def extend(self, item, values):
        for v in values:
            self.row(item, v)


def build_table(root: ET.Element, used_mac: str, used_sn: str) -> Table:
    t = Table()

    sysinfo   = child(root, "SysInfo/Entry")
    epon      = child(root, "EPON")
    epon_onu  = child(root, "EPON/ONU")
    pon       = child(root, "EPON/PON")
    gpon      = child(root, "GPON")
    gpon_onu  = child(root, "GPON/ONU")
    gpon_loid = child(root, "GPON/LOIDAuth")
    epon_loid = child(root, "EPON/LOIDAuth")
    build     = child(root, "Buildinfo/Entry")
    meshinfo  = child(root, "MeshInfo/Entry0")
    mesh_cfg  = child(root, "Mesh/common")
    mesh_map  = child(root, "Mesh/mapcfg")

    profile = attr(build, "ProfileName")
    model = attr(sysinfo, "Model", "—")

    # --- 1. อุปกรณ์ / ONU ---------------------------------------------------
    t.cat("1. อุปกรณ์ / ONU")
    t.row("รุ่น", model)
    t.row("GPON SN", attr(gpon_onu, "SerialNumber"))
    t.row("Vendor / EquipmentID",
          f"{attr(gpon_onu, 'VendorId')} / {attr(gpon_onu, 'EquipmentId')}".strip(" /"))
    # firmware active / standby
    simgs = [c for c in list(gpon) if c.tag.startswith("SoftImage")] if gpon is not None else []
    active_fw = next((attr(i, "Version") for i in simgs if attr(i, "Active") == "1"), "")
    standby_fw = next((attr(i, "Version") for i in simgs if attr(i, "Active") == "0"), "")
    t.row("Firmware", f"Active {active_fw or '—'} / Standby {standby_fw or '—'}")
    t.row("เวอร์ชันระบบ", f"{attr(sysinfo, 'SWVer')} / FW {attr(sysinfo, 'FWVer')}".strip(" /"))
    t.row("Build", f"{profile} ({attr(build, 'BulidTime')}, r{attr(build, 'SvnRevision')})")
    loid = attr(gpon_loid, "LOID") or attr(epon_loid, "LOID0")
    t.row("LOID (PON auth)", loid)
    t.row("MAC ที่ใช้ถอดรหัส", f"{used_mac} / SN {used_sn}")
    t.row("Mesh AL-MAC", attr(mesh_map, "AL-MAC"))

    # --- 2. บัญชี & รหัสผ่าน ------------------------------------------------
    t.cat("2. บัญชี & รหัสผ่าน")
    acc = child(root, "Account")
    for e in numbered_entries(acc):
        if attr(e, "Active", "Yes") != "Yes":
            continue
        user = attr(e, "username")
        pwd = attr(e, "web_passwd")
        if user:
            t.row(f"Web {user}", f"{pwd} (เปิด)")
    telnet = child(acc, "TelnetEntry")
    if telnet is not None:
        t.row("Telnet", f"{attr(telnet,'telnet_username')} / {attr(telnet,'telnet_passwd')} "
                        f"(พอร์ต {attr(telnet,'telnet_port')}, {yesno(attr(telnet,'Active'))})")
    ftp = child(acc, "FtpEntry")
    if ftp is not None:
        t.row("FTP", f"{attr(ftp,'ftp_username')} / {attr(ftp,'ftp_passwd')} "
                     f"(พอร์ต {attr(ftp,'ftp_port')}, {yesno(attr(ftp,'Active'))})")
    console = child(acc, "ConsoleEntry")
    if console is not None:
        t.row("Console", f"{attr(console,'console_username')} / {attr(console,'console_passwd')} "
                         f"({yesno(attr(console,'Active'))})")
    apsec0 = numbered_entries(child(root, "WIFIAPSec"))
    if apsec0:
        t.row("RADIUS secret", attr(apsec0[0], "RadiusSecret"))

    # --- 3. WAN / PPPoE / IP ------------------------------------------------
    t.cat("3. WAN / PPPoE / IP")
    wan = child(root, "Wan")
    for pvc in list(wan) if wan is not None else []:
        if not pvc.tag.startswith("PVC"):
            continue
        e = child(pvc, "Entry0")
        if e is None or not attr(e, "USERNAME") and not attr(e, "IPVERSION"):
            continue
        name = pvc.tag
        t.row(f"{name} — โหมด",
              f"{attr(e,'WanMode','—')} / VLAN {attr(pvc,'VLANID')} / "
              f"{attr(pvc,'ENCAP') or attr(e,'ENCAP','—')} / MTU {attr(e,'MTU','—')}")
        if attr(e, "USERNAME"):
            t.row(f"{name} — PPPoE user / pass",
                  f"{attr(e,'USERNAME')} / {attr(e,'PASSWORD')}")
        if attr(e, "IP_last"):
            t.row(f"{name} — IP / Gateway",
                  f"{attr(e,'IP_last')} / {attr(e,'GW_last')}")
        if attr(e, "IP6_last") or attr(e, "PDPrefix"):
            t.row(f"{name} — IPv6",
                  f"{attr(e,'IP6_last')} / prefix {attr(e,'PDPrefix')}")
    dproxy = child(root, "Dproxy/Entry")
    t.row("DNS upstream",
          f"{attr(dproxy,'Primary_DNS')}, {attr(dproxy,'Secondary_DNS')}")

    # --- 4. LAN / DHCP / DNS -----------------------------------------------
    t.cat("4. LAN / DHCP / DNS")
    lan = child(root, "Lan/Entry0")
    t.row("LAN IP", f"{attr(lan,'IP')} / {attr(lan,'netmask')}")
    lan6 = attr(lan, "IP6")
    if lan6:
        t.row("LAN IPv6", f"{lan6}/{attr(lan,'PREFIX6')}")
    dhcp = child(root, "Dhcpd/Common")
    if dhcp is not None:
        end = int(attr(dhcp, "start", "0").split(".")[-1] or 0) + int(attr(dhcp, "pool_count", "0") or 0) - 1
        t.row("DHCP pool",
              f"{attr(dhcp,'start')}–192.168.1.{end} / lease {int(attr(dhcp,'lease','0') or 0)//86400} วัน")
    opt60 = child(root, "Dhcpd/Option60")
    if opt60 is not None and attr(opt60, "Active") == "Yes":
        for kind, start, cnt in (
            ("STB", "startSTB", "pool_countSTB"),
            ("Phone", "startPhone", "pool_countPhone"),
            ("Camera", "startCamera", "pool_countCamera"),
            ("HGW", "startHGW", "pool_countHGW"),
        ):
            if attr(opt60, cnt):
                ip = attr(opt60, start)
                head, last = ip.rsplit(".", 1)
                end = f"{head}.{int(last) + int(attr(opt60, cnt)) - 1}"
                t.row(f"Pool {kind}", f"{ip}–{end} ({attr(opt60,cnt)} IP)")
    stp = child(root, "Lan/Stp")
    t.row("อื่น ๆ", f"STP {yesno(attr(stp,'Stpenable'))}, "
                    f"IGMP snooping {yesno(attr(child(root,'Lan/IgmpSnoop'),'igmpsnoopEnable'))}")
    dhcp6 = child(root, "Dhcp6s/Entry")
    if dhcp6 is not None:
        t.row("DHCPv6 / RA",
              f"DHCPv6 {yesno(attr(dhcp6,'Enable'))}, DNS {attr(dhcp6,'DNSserver')}")

    # --- 5. Wi-Fi -----------------------------------------------------------
    t.cat("5. Wi-Fi")
    for band_tag, band_name in (("WLan", "2.4G"), ("WLan11ac", "5G")):
        band = child(root, band_tag)
        for i, e in enumerate(numbered_entries(band)):
            ssid = attr(e, "SSID")
            if not ssid or attr(e, "EnableSSID", "1") != "1":
                continue
            key = attr(e, "WPAPSK") or attr(e, "SAEPassphrase")
            sec = attr(e, "AuthMode", "OPEN")
            t.row(f"{band_name} SSID", f"{ssid} ({hidden_mark(attr(e,'HideSSID'))}, {sec})")
            if key:
                t.row(f"{band_name} Key", key)
    common = child(root, "WLan/Common")
    t.row("Country / WPS", f"{attr(common,'Country')} / WPS {'เปิด' if attr(common,'WPSKeyWord') else 'ปิด'}")
    if apsec0:
        t.row("RADIUS server",
              f"{attr(apsec0[0],'RadiusSvrIP')}:{attr(apsec0[0],'RadiusSvrPort')}")

    # --- 6. Mesh ------------------------------------------------------------
    t.cat("6. Mesh")
    t.row("ชื่อเครื่อง", attr(meshinfo, "DeviceName"))
    t.row("Role / Steering", f"role {attr(mesh_cfg,'DeviceRole')} / steering {yesno(attr(mesh_cfg,'SteerEnable'))}")
    bands = [{"24G": "2.4G"}.get(b, b) for b in attr(mesh_map, "radio_band").split(";") if b]
    t.row("Protocol", f"{attr(mesh_map,'map_ver')}, Backhaul {', '.join(bands)}")
    t.row("สถานะ", attr(mesh_cfg, "MeshStatus"))

    # --- 7. TR-069 ----------------------------------------------------------
    t.cat("7. Remote Management (TR-069)")
    cwmp = child(root, "Cwmp/Entry")
    if cwmp is not None:
        t.row("ACS URL", attr(cwmp, "acsUrl"))
        t.row("ACS user / pass", f"{attr(cwmp,'acsUserName')} / {attr(cwmp,'acsPassword')}")
        t.row("Conn. Request",
              f"{attr(cwmp,'conReqPath')}, {attr(cwmp,'conReqUserName')} / "
              f"{attr(cwmp,'conReqPassword')}, port {attr(cwmp,'conReqPort')}")
        t.row("Periodic Inform", f"ทุก {attr(cwmp,'periodInterval')} วินาที")

    # --- 8. บริการ ----------------------------------------------------------
    t.cat("8. บริการที่เปิด–ปิด")
    fw = child(root, "Firewall/Entry")
    if fw is not None:
        wan_on = [k.replace("wan_", "").replace("_enable", "")
                  for k in ("wan_http_enable", "wan_https_enable", "wan_telnet_enable",
                            "wan_ftp_enable", "wan_snmp_enable") if attr(fw, k) == "1"]
        lan_on = [k.replace("lan_", "").replace("_enable", "")
                  for k in ("lan_http_enable", "lan_https_enable", "lan_telnet_enable",
                            "lan_ftp_enable", "lan_snmp_enable") if attr(fw, k) == "1"]
        t.row("WAN services", ", ".join(wan_on) or "ปิดทั้งหมด")
        t.row("LAN services", ", ".join(lan_on) or "ปิดทั้งหมด")
    snmp = child(root, "Snmpd/Entry")
    if snmp is not None:
        t.row("SNMP", f"{yesno(attr(snmp,'Active'))}, community {attr(snmp,'rocommunity')} / "
                      f"{attr(snmp,'rwcommunity')}")
    t.row("UPnP", yesno(attr(child(root, "Upnpd/Entry"), "Active")))
    t.row("DLNA / DMS", yesno(attr(child(root, "DMS/Entry"), "Enable")))
    usb = child(root, "usbRestore/Entry")
    if usb is not None:
        t.row("USB restore", f"{attr(usb,'dev')} → {attr(usb,'target')} "
                             f"(auto {yesno(attr(usb,'autorestore'))})")

    # --- 9. Firewall / Routing / NAT ---------------------------------------
    t.cat("9. Firewall / Routing / NAT")
    if fw is not None:
        t.row("Firewall", f"{yesno(attr(fw,'firewall_status'))}, SPI {yesno(attr(fw,'spi_status'))}, "
                          f"level {attr(fw,'firewall_level')}")
        t.row("WAN ping", yesno(attr(fw, "wan_ping_enable")))
    ddos = child(root, "DDos/Entry")
    if ddos is not None:
        t.row("DoS protection",
              f"enabled 0x{attr(ddos,'enabled')}, SYN {attr(ddos,'synsynflood')}, "
              f"UDP {attr(ddos,'sysudpflood')}, ICMP {attr(ddos,'sysicmpflood')}")
    nat = child(root, "NatPortMap/Common")
    vir = child(root, "VirServer")
    dmz = child(root, "Dmz")
    portmap = []
    for sec_name in ("VirServer", "NatPortMap"):
        sec = child(root, sec_name)
        if sec is None:
            continue
        for e in numbered_entries(sec):
            if attr(e, "Active") in ("1", "Yes") or attr(e, "Enable") == "1":
                portmap.append(attr(e, "Name") or f"{attr(e,'ExternalPort')}->{attr(e,'InternalPort')}")
    t.row("Port Forward / DMZ", ", ".join(portmap) if portmap else "ไม่มี")
    t.row("Static Route", len(numbered_entries(child(root, "Route"))) or "ไม่มี")
    t.row("DDNS", attr(child(root, "Ddns/Common"), "Entrylist1") or "ไม่มี")
    sslca = child(root, "SslCA/Common")
    if sslca is not None:
        n_ca = sum(1 for i in range(1, 5) if attr(sslca, f"ca{i}Exist") == "1")
        t.row("CA certificate", f"{n_ca} รายการ" if n_ca else "ไม่มี")
    t.row("IP/MAC filter", f"MAC {yesno(attr(child(root,'IpMacFilter/Common'),'ActiveMac'))}")
    t.row("URL filter", yesno(attr(child(root, "UrlFilter/Common"), "Activate")))

    # --- 10. เวลา -----------------------------------------------------------
    t.cat("10. เวลา / ตั้งเวลา")
    tz = child(root, "Timezone/Entry")
    if tz is not None:
        t.row("NTP", f"{attr(tz,'SERVER')}, {attr(tz,'SERVER2')} ({attr(tz,'TZ')})")
    reboot = child(root, "RebootSchedule/Common")
    if reboot is not None:
        if attr(reboot, "RebootEnable") == "1":
            minute = int(attr(reboot, "RebootTime", "0") or 0)
            day = int(attr(reboot, "RebootDay", "0") or 0)
            when = "ทุกวัน" if day == 127 else f"day mask {day}"
            t.row("Reboot อัตโนมัติ", f"เปิด {when} เวลา {minute//60:02d}:{minute%60:02d}")
        else:
            t.row("Reboot อัตโนมัติ", "ปิด")

    # --- 11. เซนเซอร์ / Optical --------------------------------------------
    t.cat("11. เซนเซอร์ / Optical")
    if pon is not None:
        t.row("PON",
              f"อุณหภูมิ {attr(pon,'Temperature')}°C, แรงดัน {attr(pon,'SupplyVoltage')}, "
              f"Tx {attr(pon,'TxPower')} / Rx {attr(pon,'RxPower')}")
        t.row("Holdover", f"{yesno(attr(pon,'Holdover'))}, {attr(pon,'HoldoverTime')}")
    temps = numbered_entries(child(root, "TemperatureSensor"), "Entry")
    if temps:
        vals = [f"{attr(e,'Value')}°C (max {attr(e,'MaxValue')})" for e in temps
                if attr(e, "Status") == "Enabled"]
        t.row("Temperature sensor", ", ".join(vals))

    # --- 12. อื่น ๆ ---------------------------------------------------------
    t.cat("12. อื่น ๆ")
    t.row("Portal (Captive)", yesno(attr(child(root, "Portal/Entry"), "Enable")))
    alg = child(root, "ALGSwitch/Entry")
    if alg is not None:
        on = [k[:-2].upper() for k in ("FTPSW", "SIPSW", "H323SW", "RTSPSW",
                                       "L2TPSW", "IPSECSW", "PPTPSW") if attr(alg, k) == "on"]
        t.row("ALG", ", ".join(on) or "ปิดทั้งหมด")
    igmp = child(root, "IGMPproxy/Entry")
    if igmp is not None:
        t.row("IGMP proxy", f"{yesno(attr(igmp,'Active'))} (IGMP {yesno(attr(igmp,'IGMPEnable'))})")
    has_sip = re.search(r"<(SIP|Voip|VOIP)(?=[\s>])", ET.tostring(root, encoding="unicode"))
    t.row("VoIP / SIP", "มีบัญชี SIP" if has_sip else "ไม่มีบัญชี SIP (มีแค่ POTS 1 พอร์ต)")
    t.row("Host list", f"{len(numbered_entries(child(root,'Host')))} รายการ")
    dongle = child(root, "Dongle/Info")
    if dongle is not None:
        t.row("USB dongle", f"connect {attr(dongle,'ConnectStatus')} / wan {attr(dongle,'WanStatus')}")

    return t


# ----------------------------------------------------------------------------
# 4) ส่งออก
# ----------------------------------------------------------------------------

def md_escape(s: str) -> str:
    return str(s).replace("|", "\\|")


def write_markdown(rows, path: Path):
    lines = ["| หมวด | รายการ | ค่า / สถานะ |", "|---|---|---|"]
    for cat, item, value in rows:
        if cat is not None:
            lines.append(f"| **{md_escape(cat)}** | | |")
        else:
            lines.append(f"| | {md_escape(item)} | {md_escape(value)} |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_html(rows, path: Path, meta: dict):
    """สร้างไฟล์ HTML เดี่ยว (มี CSS/JS ในตัว) พร้อมช่องค้นหา"""
    esc = lambda s: html_escape(str(s), quote=True)

    n_data = sum(1 for r in rows if r[1] is not None)
    body = []
    for cat, item, value in rows:
        if cat is not None:
            body.append(f'<tr class="cat"><td colspan="2">{esc(cat)}</td></tr>')
        else:
            body.append(
                f'<tr><td class="item">{esc(item)}</td>'
                f'<td class="val">{esc(value)}</td></tr>')

    meta_rows = "".join(
        f'<div class="meta-item"><span class="k">{esc(k)}</span>'
        f'<span class="v">{esc(v)}</span></div>'
        for k, v in meta.items()
    )

    doc = f"""<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>romfile.cfg — รายงานข้อมูล</title>
<style>
  :root {{
    --bg: #eef2f7;
    --card: #ffffff;
    --line: #dbe3ec;
    --head: #0f4c81;
    --head2: #1565a8;
    --cat: #e8f1fb;
    --txt: #1f2937;
    --muted: #64748b;
    --accent: #b91c1c;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--txt);
    font-family: "Noto Sans Thai", "Sarabun", "Segoe UI", Tahoma, sans-serif;
    line-height: 1.55;
    font-size: 15px;
  }}
  header {{
    background: linear-gradient(135deg, var(--head), var(--head2));
    color: #fff;
    padding: 26px 20px 22px;
    box-shadow: 0 2px 10px rgba(15, 76, 129, .25);
  }}
  header h1 {{ margin: 0 0 4px; font-size: 22px; font-weight: 700; }}
  header p {{ margin: 0; opacity: .85; font-size: 13px; }}
  .wrap {{ max-width: 1180px; margin: 0 auto; padding: 20px; }}
  .meta {{
    display: flex; flex-wrap: wrap; gap: 10px;
    margin-bottom: 16px;
  }}
  .meta-item {{
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 8px 14px;
    font-size: 13px;
  }}
  .meta-item .k {{ color: var(--muted); margin-right: 8px; }}
  .meta-item .v {{ font-weight: 600; }}
  .toolbar {{
    display: flex; align-items: center; gap: 12px;
    margin-bottom: 12px;
  }}
  #q {{
    flex: 1; max-width: 420px;
    padding: 10px 14px;
    border: 1px solid var(--line);
    border-radius: 10px;
    font-size: 14px;
    outline: none;
    background: var(--card);
  }}
  #q:focus {{ border-color: var(--head2); box-shadow: 0 0 0 3px rgba(21,101,168,.15); }}
  #count {{ color: var(--muted); font-size: 13px; }}
  .warn {{
    margin-left: auto; color: var(--accent); font-size: 12.5px; font-weight: 600;
  }}
  .tablebox {{
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 12px;
    overflow: auto;
    box-shadow: 0 1px 4px rgba(15, 23, 42, .05);
  }}
  table {{ width: 100%; border-collapse: collapse; min-width: 560px; }}
  thead th {{
    position: sticky; top: 0; z-index: 2;
    background: var(--head);
    color: #fff;
    text-align: left;
    padding: 12px 16px;
    font-size: 13px;
    letter-spacing: .02em;
    white-space: nowrap;
  }}
  tbody td {{ padding: 9px 16px; border-top: 1px solid var(--line); vertical-align: top; }}
  tr.cat td {{
    background: var(--cat);
    color: var(--head);
    font-weight: 700;
    font-size: 14px;
    padding: 11px 16px;
    border-top: 2px solid #c9dcf2;
  }}
  tr.cat:first-child td {{ border-top: none; }}
  td.item {{ width: 260px; color: #334155; }}
  td.val {{ font-family: "JetBrains Mono", "Cascadia Code", Consolas, monospace; }}
  tbody tr:not(.cat):hover td {{ background: #f7fafd; }}
  footer {{ color: var(--muted); font-size: 12px; text-align: center; padding: 18px 10px 26px; }}
  @media (max-width: 720px) {{
    td.item {{ width: auto; }}
    .warn {{ display: none; }}
  }}
  @media print {{
    body {{ background: #fff; }}
    .toolbar, footer {{ display: none; }}
    .tablebox {{ border: none; box-shadow: none; }}
    thead th {{ position: static; }}
  }}
</style>
</head>
<body>
<header>
  <h1>รายงานข้อมูล romfile.cfg</h1>
  <p>ถอดรหัสและสรุปเป็นหมวดหมู่</p>
</header>
<div class="wrap">
  <div class="meta">{meta_rows}</div>
  <div class="toolbar">
    <input id="q" type="search" placeholder="ค้นหา SSID, IP, รหัสผ่าน, หมวด…" autocomplete="off">
    <span id="count"></span>
    <span class="warn">⚠ ไฟล์นี้มีข้อมูลอ่อนไหว</span>
  </div>
  <div class="tablebox">
    <table id="tbl">
      <thead><tr><th>รายการ</th><th>ค่า / สถานะ</th></tr></thead>
      <tbody>
{chr(10).join(body)}
      </tbody>
    </table>
  </div>
</div>
<footer>สร้างเมื่อ {esc(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))} · {n_data} รายการ</footer>
<script>
(function () {{
  const rows = Array.from(document.querySelectorAll('#tbl tbody tr'));
  const groups = [];
  let cur = null;
  for (const r of rows) {{
    if (r.classList.contains('cat')) {{
      cur = [r, false];
      groups.push(cur);
    }} else if (cur) {{
      r.dataset.group = groups.length - 1;
    }}
  }}
  const q = document.getElementById('q');
  const count = document.getElementById('count');

  function apply() {{
    const term = q.value.trim().toLowerCase();
    let visible = 0;
    for (const g of groups) g[1] = false;
    for (const r of rows) {{
      if (r.classList.contains('cat')) continue;
      const hit = !term || r.textContent.toLowerCase().includes(term);
      r.style.display = hit ? '' : 'none';
      if (hit) {{
        visible++;
        groups[+r.dataset.group][1] = true;
      }}
    }}
    for (const [catRow, hit] of groups) {{
      catRow.style.display = (!term || hit) ? '' : 'none';
    }}
    count.textContent = term ? `พบ ${{visible}} / {n_data} รายการ` : `ทั้งหมด {n_data} รายการ`;
  }}
  q.addEventListener('input', apply);
  apply();
}})();
</script>
</body>
</html>
"""
    path.write_text(doc, encoding="utf-8")


def write_csv(rows, path: Path):
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["หมวด", "รายการ", "ค่า / สถานะ"])
        for cat, item, value in rows:
            if cat is not None:
                w.writerow([cat, "", ""])
            else:
                w.writerow(["", item, value])


def write_xlsx(rows, path: Path) -> bool:
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment
    except ImportError:
        return False

    wb = Workbook()
    ws = wb.active
    ws.title = "romfile"
    ws.append(["หมวด", "รายการ", "ค่า / สถานะ"])

    bold = Font(bold=True)
    fill = PatternFill("solid", fgColor="DDEBF7")
    wrap = Alignment(wrap_text=True, vertical="top")

    for c in ws[1]:
        c.font = bold
        c.fill = fill
    for cat, item, value in rows:
        if cat is not None:
            ws.append([cat, "", ""])
            r = ws.max_row
            for c in ws[r]:
                c.font = bold
                c.fill = fill
        else:
            ws.append(["", item, value])
            r = ws.max_row
            for c in ws[r]:
                c.alignment = wrap

    ws.column_dimensions["A"].width = 28
    ws.column_dimensions["B"].width = 30
    ws.column_dimensions["C"].width = 78
    ws.freeze_panes = "A2"
    wb.save(path)
    return True


# ----------------------------------------------------------------------------
# 5) main
# ----------------------------------------------------------------------------

def main() -> int:
    p = argparse.ArgumentParser(
        description="ถอดรหัส romfile.cfg (รูปแบบ AES:) และส่งออกเป็นตาราง")
    p.add_argument("romfile", help="ไฟล์ romfile.cfg")
    p.add_argument("--mac", help="MAC address ของเราเตอร์ (จำเป็นสำหรับ format AES:)")
    p.add_argument("--sn", default="", help="GPON/Serial Number (ว่าง = T3THAB112233)")
    p.add_argument("--key", help="ระบุ AES-256 key ตรง ๆ เป็น hex 64 ตัว (แทน mac/sn)")
    p.add_argument("--format", default="html",
                   choices=["html", "csv", "md", "xlsx", "all"],
                   help="รูปแบบผลลัพธ์ (ค่าเริ่มต้น: html)")
    p.add_argument("-o", "--output", help="ชื่อไฟล์ผลลัพธ์ (ไม่ต้องใส่ extension)")
    p.add_argument("--save-xml", help="บันทึก XML ที่ถอดแล้วลงไฟล์นี้")
    p.add_argument("--mask", action="store_true",
                   help="ปิดบังรหัสผ่าน/คีย์ในผลลัพธ์")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args()

    src = Path(args.romfile)
    if not src.is_file():
        print(f"ไม่พบไฟล์: {src}", file=sys.stderr)
        return 1
    raw = src.read_bytes()

    # ---- decrypt ----
    used_mac = used_sn = ""
    if raw[:4] == b"AES:":
        if not args.key and not args.mac:
            print("ไฟล์เป็น format AES: ต้องระบุ --mac (และ --sn ถ้ามี)", file=sys.stderr)
            return 1
        if args.key:
            try:
                key = bytes.fromhex(re.sub(r"[^0-9A-Fa-f]", "", args.key))
                if len(key) != 32:
                    raise ValueError
            except ValueError:
                print("--key ต้องเป็น hex 32 ไบต์ (64 ตัวอักษร)", file=sys.stderr)
                return 1
            iv, ct = raw[4:20], raw[20:]
            xml_text = aes256_cbc_decrypt(key, iv, ct).decode("utf-8", "replace")
            used_mac, used_sn = "(key ตรง)", ""
        else:
            try:
                xml_text, used_mac, used_sn = decode_v2(raw, args.mac, args.sn)
            except ValueError as e:
                print(f"ผิดพลาด: {e}", file=sys.stderr)
                return 1
    else:
        print("[*] ตรวจพบ format เก่า (v1) — กำลังถอด…")
        xml_text = decode_v1(raw)
        used_mac, used_sn = "(v1)", ""

    if args.save_xml:
        Path(args.save_xml).write_text(xml_text, encoding="utf-8")
        print(f"[+] บันทึก XML: {args.save_xml}")

    # ---- parse ----
    try:
        root = ET.fromstring(sanitize_xml(xml_text.lstrip("\ufeff \t\r\n")))
    except ET.ParseError as e:
        print(f"parse XML ไม่สำเร็จ: {e}", file=sys.stderr)
        return 1
    if root.tag != "ROMFILE":
        print(f"คำเตือน: root tag คือ <{root.tag}> (คาดว่า <ROMFILE>)", file=sys.stderr)

    table = build_table(root, used_mac, used_sn)

    if args.mask:
        secret_item = re.compile(
            r"(pass|key|secret|community|snmp|superadmin|\badmin\b|user3|"
            r"telnet|ftp|console|pppoe user|acs user|radius)", re.I)

        def mask_value(v: str) -> str:
            status = re.search(r"\s*\((เปิด|ปิด)\)\s*$", v)
            return "••••••" + (f" ({status.group(1)})" if status else "")

        table.rows = [
            (cat, item, mask_value(value) if item and secret_item.search(item) else value)
            for cat, item, value in table.rows
        ]

    # ---- output ----
    base = Path(args.output) if args.output else src.with_suffix("")
    if base.suffix:
        base = base.with_suffix("")
    formats = ["html", "csv", "md", "xlsx"] if args.format == "all" else [args.format]
    written = []
    meta = {
        "ไฟล์ต้นฉบับ": src.name,
        "MAC": used_mac or "—",
        "SN": used_sn or "—",
        "จำนวนรายการ": f"{sum(1 for r in table.rows if r[1] is not None)}",
    }

    for fmt in formats:
        out = base.with_suffix(f".{fmt}")
        if fmt == "html":
            write_html(table.rows, out, meta)
        elif fmt == "csv":
            write_csv(table.rows, out)
        elif fmt == "md":
            write_markdown(table.rows, out)
        elif fmt == "xlsx":
            if not write_xlsx(table.rows, out):
                print("[!] ข้าม xlsx: ยังไม่ได้ติดตั้ง openpyxl (pip install openpyxl)")
                continue
        written.append(str(out))

    print(f"[+] ถอดรหัสสำเร็จ (MAC={used_mac}, SN={used_sn})")
    print(f"[+] จำนวนรายการ: {sum(1 for r in table.rows if r[1] is not None)}")
    for w in written:
        print(f"    - {w}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
