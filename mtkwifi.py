#!/usr/bin/env python3
"""

Programa autocontenido: solo necesita Python 3 (y PyQt6 para la ventana).
"""

import argparse
import configparser
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict, field
from datetime import datetime

try:
    from PyQt6.QtCore import (Qt, QProcess, QAbstractTableModel, QModelIndex, QSortFilterProxyModel,
                              QThread, QTimer, pyqtSignal, QRectF, QSettings, QItemSelectionModel,
                              QTranslator, QLocale, QLibraryInfo)
    from PyQt6.QtGui import (QColor, QPainter, QFont, QGuiApplication, QBrush, QAction, QIcon,
                             QPixmap)
    from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
                                 QTableView, QHeaderView, QLineEdit, QComboBox, QPushButton,
                                 QLabel, QSpinBox, QStyledItemDelegate, QDialog, QFormLayout,
                                 QCheckBox, QDialogButtonBox, QMessageBox, QAbstractItemView,
                                 QFrame, QStyle, QMenu, QPlainTextEdit)
    QT = True
except ImportError:
    QT = False

ICONO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256">
  <defs>
    <linearGradient id="fondo" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#2f80ed"/>
      <stop offset="1" stop-color="#1b3f8f"/>
    </linearGradient>
    <linearGradient id="caja" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#ffffff"/>
      <stop offset="1" stop-color="#dfe7f3"/>
    </linearGradient>
  </defs>
  <!-- fondo -->
  <rect x="8" y="8" width="240" height="240" rx="52" fill="url(#fondo)"/>
  <!-- ondas WiFi -->
  <g fill="none" stroke="#ffffff" stroke-linecap="round" stroke-width="15">
    <path d="M 48 112 A 112 112 0 0 1 208 112" opacity="0.55"/>
    <path d="M 76 134 A 74 74 0 0 1 180 134" opacity="0.8"/>
    <path d="M 102 154 A 36 36 0 0 1 154 154"/>
  </g>
  <!-- punto de acceso -->
  <rect x="56" y="172" width="144" height="44" rx="14" fill="url(#caja)"/>
  <circle cx="128" cy="160" r="11" fill="#ffffff"/>
  <circle cx="84" cy="194" r="6" fill="#27ae60"/>
  <circle cx="104" cy="194" r="6" fill="#27ae60"/>
  <circle cx="124" cy="194" r="6" fill="#f2c94c"/>
  <rect x="148" y="190" width="34" height="8" rx="4" fill="#9fb3cf"/>
</svg>"""

# ============================================================================
# Cliente API de RouterOS
# Cliente mínimo del protocolo API de RouterOS (puertos 8728/8729), solo stdlib.
# ============================================================================

class ErrorRouterOS(Exception):
    pass


class RouterOS:
    def __init__(self, host, user, password, port=None, usar_ssl=False, timeout=5):
        self.host = host
        port = port or (8729 if usar_ssl else 8728)
        s = socket.create_connection((host, port), timeout=timeout)
        if usar_ssl:
            ctx = ssl.create_default_context()
            # Los routers suelen tener certificado autofirmado.
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname=host)
        self.sock = s
        self.orden("/login", name=user, password=password)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.cerrar()

    def cerrar(self):
        try:
            self.sock.close()
        except OSError:
            pass

    # --- codificación de palabras ---

    @staticmethod
    def _longitud(n):
        if n < 0x80:
            return bytes([n])
        if n < 0x4000:
            return (n | 0x8000).to_bytes(2, "big")
        if n < 0x200000:
            return (n | 0xC00000).to_bytes(3, "big")
        if n < 0x10000000:
            return (n | 0xE0000000).to_bytes(4, "big")
        return b"\xf0" + n.to_bytes(4, "big")

    def _leer(self, n):
        datos = b""
        while len(datos) < n:
            trozo = self.sock.recv(n - len(datos))
            if not trozo:
                raise ErrorRouterOS(f"{self.host}: conexión cerrada")
            datos += trozo
        return datos

    def _leer_longitud(self):
        b = self._leer(1)[0]
        if b < 0x80:
            return b
        if b < 0xC0:
            return ((b & 0x3F) << 8) | self._leer(1)[0]
        if b < 0xE0:
            return ((b & 0x1F) << 16) | int.from_bytes(self._leer(2), "big")
        if b < 0xF0:
            return ((b & 0x0F) << 24) | int.from_bytes(self._leer(3), "big")
        return int.from_bytes(self._leer(4), "big")

    def _enviar(self, palabras):
        buf = b""
        for p in palabras:
            p = p.encode()
            buf += self._longitud(len(p)) + p
        self.sock.sendall(buf + b"\x00")

    def _frase(self):
        palabras = []
        while True:
            n = self._leer_longitud()
            if n == 0:
                return palabras
            palabras.append(self._leer(n).decode(errors="replace"))

    # --- API pública ---

    def orden(self, ruta, **params):
        """Ejecuta una orden y devuelve la lista de registros (!re) como dicts."""
        palabras = [ruta] + [f"={k.replace('_', '-')}={v}" for k, v in params.items()]
        self._enviar(palabras)
        filas, error = [], None
        while True:
            frase = self._frase()
            if not frase:
                continue
            tipo, campos = frase[0], {}
            for p in frase[1:]:
                if p.startswith("="):
                    k, _, v = p[1:].partition("=")
                    campos[k] = v
            if tipo == "!re":
                filas.append(campos)
            elif tipo == "!trap":
                error = campos.get("message", "error")
            elif tipo == "!fatal":
                raise ErrorRouterOS(f"{self.host}: {' '.join(frase[1:])}")
            elif tipo == "!done":
                if error:
                    raise ErrorRouterOS(f"{self.host}: {ruta}: {error}")
                return filas

    def imprimir(self, ruta):
        return self.orden(ruta.rstrip("/") + "/print")


# ============================================================================
# Fabricante por MAC
# Fabricante a partir de la MAC, con caché en disco.
#
# Orden de búsqueda: caché -> bases OUI locales (nmap, hwdata) -> api.macvendors.com.
# A la API solo se envía el prefijo OUI (3 bytes), nunca la MAC completa.
# ============================================================================

RUTA_CACHE_FAB = os.path.expanduser("~/.cache/mtkwifi/fabricantes.json")
FAB_BASES = [
    ("/usr/share/nmap/nmap-mac-prefixes", re.compile(r"^([0-9A-F]{6,9})\s+(.+)$")),
    ("/usr/share/hwdata/oui.txt", re.compile(r"^([0-9A-F]{2})-([0-9A-F]{2})-([0-9A-F]{2})\s+\(hex\)\s+(.+)$")),
]
FAB_API = "https://api.macvendors.com/{}"
FAB_MAX_ONLINE = 5          # consultas a la FAB_API por llamada (la FAB_API limita a ~1/s)
FAB_DESCONOCIDO = ""        # se guarda también para no volver a preguntar

_fab_cerrojo = threading.Lock()
_fab_cache = None
_fab_bases = None


def _fab_cargar_cache():
    global _fab_cache
    if _fab_cache is None:
        try:
            with open(RUTA_CACHE_FAB) as f:
                _fab_cache = json.load(f)
        except (OSError, ValueError):
            _fab_cache = {}
    return _fab_cache


def _fab_guardar_cache():
    os.makedirs(os.path.dirname(RUTA_CACHE_FAB), exist_ok=True)
    tmp = RUTA_CACHE_FAB + ".tmp"
    with open(tmp, "w") as f:
        json.dump(dict(sorted(_fab_cache.items())), f, ensure_ascii=False, indent=1)
    os.replace(tmp, RUTA_CACHE_FAB)


def _fab_cargar_bases():
    """{prefijo_hex: fabricante}; prefijos de 6 (MA-L), 7 (MA-M) o 9 (MA-S) cifras."""
    global _fab_bases
    if _fab_bases is None:
        _fab_bases = {}
        for ruta, patron in FAB_BASES:
            try:
                with open(ruta, encoding="utf-8", errors="replace") as f:
                    for linea in f:
                        m = patron.match(linea.strip())
                        if not m:
                            continue
                        g = m.groups()
                        prefijo, nombre = "".join(g[:-1]), g[-1].strip()
                        _fab_bases.setdefault(prefijo, nombre)
            except OSError:
                pass
    return _fab_bases


_FAB_SUFIJOS = re.compile(
    r"[,.]?\s+(co\.?,?\s*ltd\.?|corporation|corp\.?|inc\.?|incorporated|ltd\.?|limited|"
    r"llc|gmbh|s\.?a\.?|b\.?v\.?|ag|technologies|technology|tech|network|"
    r"communications?|electronics?|international|holdings?)$", re.I)


def fabricante_corto(nombre):
    """'Xiamen Yealink Network Technology Co.,Ltd.' -> 'Xiamen Yealink'."""
    anterior = None
    while nombre != anterior:
        anterior, nombre = nombre, _FAB_SUFIJOS.sub("", nombre.strip(" ,.")).strip()
    return nombre or anterior


def _fab_hex(mac):
    return re.sub(r"[^0-9A-F]", "", mac.upper())


def _fab_privada(mac):
    try:
        return bool(int(_fab_hex(mac)[:2], 16) & 0x02)
    except ValueError:
        return False


def _fab_local(h):
    bases = _fab_cargar_bases()
    for n in (9, 7, 6):
        if h[:n] in bases:
            return bases[h[:n]]
    return None


def _fab_online(oui):
    req = urllib.request.Request(FAB_API.format(oui), headers={"User-Agent": "mtkwifi"})
    try:
        with urllib.request.urlopen(req, timeout=4) as r:
            return r.read().decode(errors="replace").strip()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return FAB_DESCONOCIDO
        return None  # 429 (límite) u otro: se reintentará otro día
    except (OSError, ValueError):
        return None


def buscar_fabricantes(macs, online=True):
    """{mac: fabricante} para una lista de MACs. Las MAC privadas (aleatorias) no
    tienen fabricante. Lo nuevo se guarda en la caché."""
    with _fab_cerrojo:
        cache = _fab_cargar_cache()
        res, cambios, consultas = {}, False, 0
        for mac in macs:
            h = _fab_hex(mac)
            if len(h) != 12:
                continue
            if _fab_privada(mac):
                res[mac] = "MAC privada"
                continue
            # La caché se indexa por el prefijo más largo que haya resuelto
            clave = next((h[:n] for n in (9, 7, 6) if h[:n] in cache), None)
            if clave is not None:
                res[mac] = cache[clave]
                continue
            nombre = _fab_local(h)
            if nombre is None and online and consultas < FAB_MAX_ONLINE:
                if consultas:
                    time.sleep(1.1)
                consultas += 1
                nombre = _fab_online(h[:6])
            if nombre is None:
                continue  # sin respuesta: no se cachea
            prefijo = next((h[:n] for n in (9, 7) if _fab_bases and h[:n] in _fab_bases), h[:6])
            nombre = fabricante_corto(nombre)
            cache[prefijo] = nombre
            res[mac] = nombre
            cambios = True
        if cambios:
            try:
                _fab_guardar_cache()
            except OSError:
                pass
        return res


# ============================================================================
# Recogida de datos de los routers
# Recogida de clientes WiFi desde el CAPsMAN (y, si hace falta, desde cada AP).
# ============================================================================

RUTA_CONFIG = os.path.expanduser("~/.config/mtkwifi.ini")
RUTA_NOMBRES = os.path.expanduser("~/.config/mtkwifi-nombres.json")


@dataclass
class Cliente:
    ap: str
    ssid: str
    interfaz: str
    mac: str
    ip: str = ""
    nombre: str = ""
    origen_nombre: str = ""     # lease-comment, dhcp, dns, ...
    banda: str = ""             # "2,4 GHz" / "5 GHz" / "6 GHz"
    estandar: str = ""          # ax, ac, n...
    senal: int | None = None    # dBm
    tx: float | None = None     # Mbps (AP -> cliente)
    rx: float | None = None     # Mbps (cliente -> AP)
    tx_txt: str = ""
    rx_txt: str = ""
    conectado: str = ""         # uptime tal cual lo da RouterOS
    conectado_s: int = 0
    mac_privada: bool = False
    ip_wifi: str = ""           # IP que conoce el propio AP (dhcp-address / last-ip)
    host_wifi: str = ""         # dhcp-hostname visto por el AP
    lease: str = ""             # "estático" / "dinámico" / "" (sin lease en el router)
    tipo: str = "wifi"          # "wifi" / "cable"
    puerto: str = ""            # cable: puerto del router o AP donde está enchufado
    fabricante: str = ""

    def dict(self):
        return asdict(self)


@dataclass
class Resultado:
    clientes: list = field(default_factory=list)
    avisos: list = field(default_factory=list)
    aps: list = field(default_factory=list)   # identidades vistas


HERRAMIENTAS = {
    # nombre: (título, orden). -Pn porque sabemos que el equipo existe (muchos
    # móviles no responden al descubrimiento); -F = 100 puertos más comunes.
    "ping": ("Ping", ["ping", "-c", "5", "{ip}"]),
    "nmap": ("Nmap rápido", ["nmap", "-Pn", "-F", "-T4", "--open", "{ip}"]),
}


# --- configuración ---

def leer_config(ruta=None):
    """Devuelve la config, o None si el fichero no existe (hay que pedirla)."""
    ruta = ruta or RUTA_CONFIG
    if not os.path.exists(ruta):
        return None
    modo = stat.S_IMODE(os.stat(ruta).st_mode)
    if modo & 0o077:
        print(f"Aviso: {ruta} tiene permisos {modo:o}; conviene chmod 600.", file=sys.stderr)
    cfg = configparser.ConfigParser(inline_comment_prefixes=(";", "#"))
    cfg.read(ruta)
    if not cfg.has_section("manager"):
        raise SystemExit(f"{ruta}: falta la sección [manager]")
    m = cfg["manager"]
    return {
        "host": m.get("host", "192.168.1.1"),
        "user": m.get("user", "admin"),
        "password": m.get("password", ""),
        "port": m.getint("port", 0) or None,
        "ssl": m.getboolean("ssl", False),
        "aps": dict(cfg["aps"]) if cfg.has_section("aps") else {},
        "fabricantes_online": cfg.getboolean("fabricantes", "online", fallback=True),
    }


def config_por_defecto():
    return {"host": "192.168.1.1", "user": "", "password": "", "port": None,
            "ssl": False, "aps": {}, "fabricantes_online": True}


def guardar_config(cfg, ruta=None):
    """Guarda la config con permisos 600 (se crea ya restringido)."""
    ruta = ruta or RUTA_CONFIG
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    out = configparser.ConfigParser()
    out["manager"] = {
        "host": cfg["host"], "user": cfg["user"], "password": cfg["password"],
        "port": str(cfg["port"] or (8729 if cfg["ssl"] else 8728)),
        "ssl": "yes" if cfg["ssl"] else "no",
    }
    out["aps"] = cfg.get("aps") or {}
    fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        out.write(f)
    os.chmod(ruta, 0o600)
    return ruta


def pedir_config_texto():
    """Pide los datos de conexión por terminal y ofrece guardarlos."""
    import getpass
    if not sys.stdin.isatty():
        raise SystemExit(f"No existe {RUTA_CONFIG} y no hay terminal para pedir los datos.")
    print(f"No existe {RUTA_CONFIG}; introduce los datos del CAPsMAN.")
    cfg = config_por_defecto()
    cfg["host"] = input(f"Router manager [{cfg['host']}]: ").strip() or cfg["host"]
    cfg["user"] = input("Usuario: ").strip()
    cfg["password"] = getpass.getpass("Contraseña: ")
    cfg["ssl"] = input("¿Usar API-SSL (8729)? [s/N]: ").strip().lower() in ("s", "si", "sí", "y")
    if input(f"¿Guardar en {RUTA_CONFIG} (permisos 600)? [S/n]: ").strip().lower() not in ("n", "no"):
        print("Guardado en", guardar_config(cfg))
    return cfg


def conectar(cfg, host=None):
    return RouterOS(host or cfg["host"], cfg["user"], cfg["password"],
                    cfg["port"], cfg["ssl"])


# --- utilidades de formato ---

_RE_NUM = re.compile(r"(\d+(?:\.\d+)?)\s*([KMG]?)bps", re.I)


def _mbps(txt):
    """'866.6Mbps-80MHz/2S' (wireless) o '866000000' (wifi, en bps) -> Mbps."""
    if (txt or "").isdigit():
        return int(txt) / 1_000_000
    m = _RE_NUM.search(txt or "")
    if not m:
        return None
    v = float(m.group(1))
    return v / 1000 if m.group(2).upper() == "K" else v * 1000 if m.group(2).upper() == "G" else v


def _segundos(txt):
    """'1w2d3h4m5s' -> segundos."""
    mult = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    total = 0
    for n, u in re.findall(r"(\d+)([wdhms])(?!s)", txt or ""):
        total += int(n) * mult[u]
    return total


def _corto(uptime, partes=2):
    """'2w1d22h23m4s' -> '2w1d'."""
    return "".join(re.findall(r"\d+[wdhm](?!s)|\d+s", uptime or "")[:partes])


def _banda(texto_banda, frecuencia=""):
    t = (texto_banda or "").lower()
    estandar = t.split("-", 1)[1] if "-" in t else ""
    if t.startswith("2ghz"):
        return "2,4 GHz", estandar
    if t.startswith("5ghz"):
        return "5 GHz", estandar
    if t.startswith("6ghz"):
        return "6 GHz", estandar
    m = re.search(r"\b(\d{4})\b", frecuencia or "")
    if m:
        f = int(m.group(1))
        return ("2,4 GHz" if f < 3000 else "5 GHz" if f < 5925 else "6 GHz"), estandar
    return "", estandar


def _mac_privada(mac):
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def _ip_de(direccion):
    """'192.168.1.2/34567' o '192.168.1.2' -> '192.168.1.2'."""
    m = re.match(r"(\d+\.\d+\.\d+\.\d+)", direccion or "")
    return m.group(1) if m else ""


def _imprimir(r, ruta, avisos):
    try:
        return r.imprimir(ruta)
    except ErrorRouterOS as e:
        if avisos is not None:
            avisos.append(str(e))
        return []


# --- recogida ---

def _mapa_interfaces(r, identidad_local, avisos):
    """interfaz -> (ap, ssid, frecuencia) usando /interface/wifi y /interface/wifi/radio."""
    ifaces = {f.get("name"): f for f in _imprimir(r, "/interface/wifi", avisos)}
    radios = _imprimir(r, "/interface/wifi/radio", avisos)
    # 'cap' viene como "identidad@mac%interfaz"; nos quedamos con la identidad
    ap_de_radio = {rd.get("interface"): rd["cap"].split("@")[0]
                   for rd in radios if rd.get("cap")}

    def raiz(nombre, prof=0):
        f = ifaces.get(nombre, {})
        master = f.get("master-interface")
        if master and master != nombre and prof < 5:
            return raiz(master, prof + 1)
        return nombre

    mapa = {}
    for nombre, f in ifaces.items():
        r0 = raiz(nombre)
        cap = ifaces.get(r0, {}).get("cap", "")
        if cap:
            ap = cap.split("@")[0]
        elif r0 in ap_de_radio:
            ap = ap_de_radio[r0]
        elif "operated by CAP" in ifaces.get(r0, {}).get(".about", ""):
            ap = ""  # interfaz de una CAP que no sabemos identificar
        else:
            ap = identidad_local
        ssid = f.get("configuration.ssid") or f.get("ssid") or ifaces.get(r0, {}).get("configuration.ssid", "")
        frec = f.get("channel") or ifaces.get(r0, {}).get("channel", "")
        mapa[nombre] = (ap, ssid, frec)
    return mapa


def _nombres(r, avisos):
    # MAC -> [IPs], las alcanzables primero (una MAC puede tener entradas viejas)
    arp = {}
    for a in _imprimir(r, "/ip/arp", avisos):
        mac = a.get("mac-address", "").upper()
        if mac and a.get("address") and a.get("invalid") != "true":
            ips = arp.setdefault(mac, [])
            if a.get("status") in ("reachable", "delay", "permanent"):
                ips.insert(0, a["address"])
            else:
                ips.append(a["address"])
    leases = {}
    for l in _imprimir(r, "/ip/dhcp-server/lease", avisos):
        mac = l.get("mac-address", "").upper()
        if mac:
            # Preferir el lease activo si hay varios
            if mac not in leases or l.get("status") == "bound":
                leases[mac] = l
    dns = {}
    for d in _imprimir(r, "/ip/dns/static", avisos):
        if d.get("address") and d.get("name") and d.get("disabled") != "true":
            dns.setdefault(d["address"], d["name"])
    return arp, leases, dns


def _cliente_de(fila, ap, ssid, frec):
    mac = fila.get("mac-address", "").upper()
    banda, estandar = _banda(fila.get("band", ""), frec)
    senal = fila.get("signal") or fila.get("signal-strength", "")
    m = re.match(r"-?\d+", senal)
    return Cliente(
        ap=ap or "?",
        ssid=fila.get("ssid") or ssid,
        interfaz=fila.get("interface", ""),
        mac=mac,
        banda=banda,
        estandar=estandar,
        senal=int(m.group(0)) if m else None,
        tx=_mbps(fila.get("tx-rate")),
        rx=_mbps(fila.get("rx-rate")),
        tx_txt=fila.get("tx-rate", ""),
        rx_txt=fila.get("rx-rate", ""),
        conectado=_corto(fila.get("uptime", "")),
        conectado_s=_segundos(fila.get("uptime", "")),
        mac_privada=_mac_privada(mac),
        ip_wifi=fila.get("dhcp-address") or fila.get("last-ip", ""),
        host_wifi=fila.get("dhcp-hostname", ""),
    )


def _registro_wireless(r, identidad):
    """Clientes del paquete 'wireless' clásico (p. ej. la wlan del propio router).
    Si el paquete no existe la orden falla y se ignora sin aviso."""
    ifaces = {f.get("name"): f for f in _imprimir(r, "/interface/wireless", None)}
    clientes = []
    for f in _imprimir(r, "/interface/wireless/registration-table", None):
        if f.get("ap") == "true" or f.get("wds") == "true":
            continue  # enlaces entre APs, no clientes
        i = ifaces.get(f.get("interface"), {})
        c = _cliente_de(f, identidad, i.get("ssid", ""), i.get("frequency", ""))
        banda, _ = _banda(i.get("band", ""))
        c.banda = c.banda or banda
        # El estándar lo da la tasa: HT/VHT llevan ancho de canal ("-20MHz")
        tasa = f.get("tx-rate", "")
        c.estandar = "ac" if "VHT" in tasa else "n" if "MHz" in tasa else "g" if c.tx and c.tx > 11 else "b"
        clientes.append(c)
    return clientes


def _leer_ap(cfg, host, nombre_cfg, avisos):
    """Lee la registration-table directamente de un AP."""
    try:
        with conectar(cfg, host) as r:
            ident = (_imprimir(r, "/system/identity", avisos) or [{}])[0].get("name") or nombre_cfg
            mapa = _mapa_interfaces(r, ident, avisos)
            return [_cliente_de(f, *(mapa.get(f.get("interface")) or (ident, "", "")))
                    for f in _imprimir(r, "/interface/wifi/registration-table", avisos)
                    ] + _registro_wireless(r, ident)
    except (OSError, ErrorRouterOS) as e:
        avisos.append(f"AP {nombre_cfg} ({host}): {e}")
        return []


_INALAMBRICAS = ("wifi", "wlan", "cap-")


def _es_cable(puerto):
    return bool(puerto) and not puerto.startswith(_INALAMBRICAS)


def _cableados(cfg, r, identidad, caps, excluir, arp, avisos):
    """Equipos vistos por cable en el bridge del manager (dentro del tiempo de
    envejecimiento de la tabla de hosts, ~5 min sin tráfico y desaparecen).

    Para saber en qué MikroTik y puerto entra cada uno se mira la tabla de hosts
    de todos los MikroTik de la LAN (CAPs y vecinos MNDP, mismas credenciales) y
    se queda el más «aguas abajo» que lo ve en un puerto que no es el de subida."""
    hosts = _imprimir(r, "/interface/bridge/host", avisos)
    propias = {h["mac-address"].upper() for h in hosts if h.get("local") == "true"}
    # MACs aprendidas por un puerto inalámbrico en cualquier equipo: son (o acaban de ser)
    # clientes WiFi aunque ya no estén en la registration-table
    inalambricas = {h.get("mac-address", "").upper() for h in hosts
                    if h.get("local") != "true" and not _es_cable(h.get("on-interface", ""))}
    vistos = {}
    for h in hosts:
        mac = h.get("mac-address", "").upper()
        puerto = h.get("on-interface") or h.get("interface", "")
        if (mac and h.get("local") != "true" and _es_cable(puerto)
                and mac not in excluir):
            vistos[mac] = puerto

    # Otros MikroTik de la LAN: las CAPs y los vecinos MNDP (switches, routers...)
    ip_por_mac = {m: ips[0] for m, ips in arp.items() if ips}
    equipos = {}  # identidad -> {"ip", "macs", "ap"}
    for c in caps:
        ident = c.get("identity") or "?"
        mac_cap = (c.get("address", "").split("%")[0]).upper()
        equipos[ident] = {"ip": _ip_de(c.get("address", "")) or ip_por_mac.get(mac_cap),
                          "macs": {mac_cap, c.get("base-mac", "").upper()}, "ap": True}
    for n in _imprimir(r, "/ip/neighbor", avisos):
        ident = n.get("identity") or n.get("address")
        if n.get("platform") != "MikroTik" or not ident or ident == identidad:
            continue
        mac = n.get("mac-address", "").upper()
        if mac in propias:
            continue
        e = equipos.setdefault(ident, {"ip": None, "macs": set(), "ap": False})
        e["ip"] = e["ip"] or _ip_de(n.get("address", "")) or ip_por_mac.get(mac)
        e["macs"].add(mac)

    def tabla_hosts(ident):
        ip = equipos[ident]["ip"]
        if not ip:
            return ident, None, "sin IP"
        try:
            with conectar(cfg, ip) as a:
                return ident, a.imprimir("/interface/bridge/host"), None
        except (OSError, ErrorRouterOS) as e:
            return ident, None, f"{ip}: {e}"

    # Tablas de hosts de cada equipo: {identidad: (macs_propias, {mac: puerto_abajo})}
    tablas = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for ident, hs, error in pool.map(tabla_hosts, list(equipos)):
            if error:
                avisos.append(f"{ident}, tabla de cable: {error}")
                continue
            # El puerto de subida es por donde ve las MACs del propio manager
            subida = {h.get("on-interface") for h in hs if h.get("mac-address", "").upper() in propias}
            abajo = {h["mac-address"].upper(): h.get("on-interface")
                     for h in hs if h.get("local") != "true" and _es_cable(h.get("on-interface"))
                     and h.get("on-interface") not in subida}
            locales = {h["mac-address"].upper() for h in hs if h.get("local") == "true"}
            inalambricas |= {h.get("mac-address", "").upper() for h in hs
                             if h.get("local") != "true" and not _es_cable(h.get("on-interface", ""))}
            tablas[ident] = (locales | equipos[ident]["macs"], abajo)
    aps = tablas

    clientes = []
    for mac, puerto in vistos.items():
        if mac in inalambricas:
            continue
        ap, donde = identidad, puerto
        candidatos = [(i, abajo[mac]) for i, (_, abajo) in aps.items() if mac in abajo]
        for i, p in candidatos:
            # Si por ese mismo puerto cuelga otro equipo candidato, ese está más cerca
            otros = [j for j, _ in candidatos if j != i
                     and any(aps[i][1].get(m) == p for m in aps[j][0])]
            if not otros:
                ap, donde = i, p
                break
        clientes.append(Cliente(ap=ap, ssid="", interfaz=donde, mac=mac, tipo="cable",
                                puerto=donde, banda="Cable", mac_privada=_mac_privada(mac)))
    # Los propios MikroTik: nombre = identidad, y una sola fila por equipo (tienen
    # varias MACs; nos quedamos con la que tiene IP en el ARP)
    por_ap = {}
    resto = []
    for c in clientes:
        ap_propio = next((i for i, (macs, _) in aps.items() if c.mac in macs), None)
        if ap_propio is None:
            resto.append(c)
            continue
        c.host_wifi = f"{ap_propio} ({'AP' if equipos[ap_propio]['ap'] else 'MikroTik'})"
        c.ip_wifi = equipos[ap_propio]["ip"] or ""  # la IP que anuncia el propio equipo
        if ap_propio not in por_ap or (c.mac in arp and por_ap[ap_propio].mac not in arp):
            por_ap[ap_propio] = c
    return resto + list(por_ap.values())


def _demo(cable=True):
    """Red inventada para probar la interfaz y hacer capturas sin routers."""
    C = Cliente
    w = [  # ap, ssid, mac, ip, nombre, origen, banda, est, señal, tx, rx, uptime
        ("ap-salon", "casa", "3C:22:FB:10:20:31", "192.168.88.21", "portatil-trabajo", "DHCP", "5 GHz", "ax", -48, 1201, 864, "3h12m"),
        ("ap-salon", "casa", "F8:54:B8:41:52:63", "192.168.88.34", "Echo cocina", "editado (local)", "2,4 GHz", "n", -57, 72, 65, "6d4h"),
        ("ap-salon", "casa", "8A:3F:12:9C:44:01", "192.168.88.40", "Pixel-8", "DHCP", "5 GHz", "ax", -63, 866, 576, "47m12s"),
        ("ap-salon", "casa", "A4:77:33:0B:5E:19", "192.168.88.41", "Chromecast", "comentario DHCP", "5 GHz", "ac", -66, 433, 390, "2w1d"),
        ("ap-salon", "casa", "E0:CC:F8:7A:11:2B", "192.168.88.47", "Mi-11", "DHCP", "2,4 GHz", "n", -79, 26, 6, "12m5s"),
        ("ap-oficina", "casa", "D0:57:7B:61:A2:90", "192.168.88.22", "sobremesa", "DHCP", "5 GHz", "ac", -55, 866, 780, "5h40m"),
        ("ap-oficina", "casa", "6C:F2:D8:EC:01:04", "192.168.88.30", "impresora", "comentario DHCP", "2,4 GHz", "n", -61, 65, 58, "4d2h"),
        ("ap-oficina", "casa", "D6:1B:7E:20:93:5A", "192.168.88.52", "iPad", "DHCP", "5 GHz", "ac", -71, 390, 292, "1h3m"),
        ("ap-planta1", "casa", "5E:09:A1:3C:77:E2", "192.168.88.44", "Galaxy-S23", "DHCP", "5 GHz", "ax", -59, 960, 720, "22m40s"),
        ("ap-planta1", "casa", "94:58:CB:33:8E:10", "192.168.88.57", "", "", "5 GHz", "ac", -84, 130, 78, "9m37s"),
        ("router", "casa-iot", "A4:E5:7C:10:7B:2F", "192.168.88.61", "sensor-jardin", "DHCP", "2,4 GHz", "n", -52, 72, 54, "1w2d"),
        ("router", "casa-iot", "80:64:7C:23:12:A6", "192.168.88.62", "enchufe-terraza", "editado (local)", "2,4 GHz", "n", -74, 43, 13, "1w3d"),
        ("router", "casa-iot", "88:13:BF:55:C5:94", "192.168.88.63", "esp32-riego", "DHCP", "2,4 GHz", "n", -81, 39, 1, "22h2m"),
    ]
    cl = [C(ap=a, ssid=s_, interfaz="", mac=m, ip=ip, nombre=n, origen_nombre=o, banda=b,
            estandar=e, senal=sg, tx=tx, rx=rx, tx_txt=f"{tx} Mbps", rx_txt=f"{rx} Mbps",
            conectado=u, conectado_s=_segundos(u), mac_privada=_mac_privada(m),
            lease="dinámico") for a, s_, m, ip, n, o, b, e, sg, tx, rx, u in w]
    if cable:
        k = [  # equipo, puerto, mac, ip, nombre
            ("router", "ether2", "10:62:E5:16:AA:01", "192.168.88.10", "nas"),
            ("router", "ether3", "48:A9:8A:7E:00:E5", "192.168.88.3", "ap-salon (AP)"),
            ("router", "ether4", "00:0C:42:A5:00:64", "192.168.88.2", "switch-garaje (MikroTik)"),
            ("switch-garaje", "ether2", "48:8F:5A:AB:00:18", "192.168.88.4", "ap-oficina (AP)"),
            ("switch-garaje", "ether5", "00:15:65:2B:00:B8", "192.168.88.70", "telefono-voip"),
            ("ap-oficina", "ether2", "08:55:31:F2:00:31", "192.168.88.5", "ap-planta1 (AP)"),
            ("ap-oficina", "ether3", "DC:A6:32:01:23:45", "192.168.88.15", "raspberrypi"),
        ]
        cl += [C(ap=a, ssid="", interfaz=p_, mac=m, ip=ip, nombre=n, origen_nombre="DHCP",
                 tipo="cable", puerto=p_, banda="Cable", lease="estático")
               for a, p_, m, ip, n in k]
    fabs = buscar_fabricantes([c.mac for c in cl], online=False)
    for c in cl:
        c.fabricante = fabs.get(c.mac, "")
    return Resultado(clientes=cl, aps=sorted({c.ap for c in cl}))


def recoger(cfg, cable=True):
    if cfg.get("demo"):
        return _demo(cable)
    res = Resultado()
    avisos = res.avisos
    try:
        r = conectar(cfg)
    except (OSError, ErrorRouterOS) as e:
        avisos.append(f"Manager {cfg['host']}: {e}")
        return res

    with r:
        identidad = (_imprimir(r, "/system/identity", avisos) or [{}])[0].get("name", cfg["host"])
        mapa = _mapa_interfaces(r, identidad, avisos)
        caps = _imprimir(r, "/interface/wifi/capsman/remote-cap", avisos)
        registro = _imprimir(r, "/interface/wifi/registration-table", avisos)
        clasicos = _registro_wireless(r, identidad)
        arp, leases, dns = _nombres(r, avisos)
        # MACs que no son equipos cableados: las radios/interfaces WiFi y sus clientes
        excluir = {f.get("mac-address", "").upper() for f in _imprimir(r, "/interface/wifi", None)}
        excluir |= {f.get("mac-address", "").upper() for f in registro}
        excluir |= {c.mac for c in clasicos}
        cableados = _cableados(cfg, r, identidad, caps, excluir, arp, avisos) if cable else []

    clientes = []
    for f in registro:
        ap, ssid, frec = mapa.get(f.get("interface"), ("", "", ""))
        if not ap:
            # Último recurso: la interfaz suele empezar por la identidad de la CAP
            iface = f.get("interface", "")
            ap = next((c.get("identity") for c in caps
                       if c.get("identity") and iface.startswith(c["identity"])), iface)
        clientes.append(_cliente_de(f, ap, ssid, frec))
    clientes.extend(clasicos)

    # ¿Hace falta preguntar a los APs? Si hay CAPs pero ningún cliente aparece en ellas,
    # o si el usuario los ha listado explícitamente en [aps].
    aps_cfg = dict(cfg["aps"])
    identidades_caps = {c.get("identity") for c in caps if c.get("identity")}
    if caps and not any(c.ap in identidades_caps for c in clientes):
        for c in caps:
            ip = _ip_de(c.get("address", ""))
            if ip and c.get("identity") not in aps_cfg:
                aps_cfg[c.get("identity") or ip] = ip
    for nombre, host in aps_cfg.items():
        clientes.extend(_leer_ap(cfg, host, nombre, avisos))

    clientes.extend(cableados)

    # Deduplicar por MAC (un cliente en roaming puede salir dos veces un instante;
    # un cliente WiFi también aparece en tablas de cable: gana el registro con señal)
    unicos = {}
    for c in clientes:
        prev = unicos.get(c.mac)
        if prev is None or (c.senal or -999) > (prev.senal or -999):
            unicos[c.mac] = c

    locales = cargar_nombres()
    for c in unicos.values():
        lease = leases.get(c.mac, {})
        if lease:
            c.lease = "dinámico" if lease.get("dynamic") == "true" else "estático"
        ips = arp.get(c.mac, [])
        c.ip = ((c.ip_wifi if c.ip_wifi in ips else ips[0] if ips else "")
                or lease.get("active-address") or c.ip_wifi or lease.get("address", ""))
        if locales.get(c.mac):
            c.nombre, c.origen_nombre = locales[c.mac], "editado (local)"
        elif lease.get("comment"):
            c.nombre, c.origen_nombre = lease["comment"], "comentario DHCP"
        elif lease.get("host-name"):
            c.nombre, c.origen_nombre = lease["host-name"], "DHCP"
        elif c.host_wifi:
            c.nombre = c.host_wifi
            c.origen_nombre = "DHCP (visto por el AP)" if c.tipo == "wifi" else "identidad del AP"
        elif c.ip and dns.get(c.ip):
            c.nombre, c.origen_nombre = dns[c.ip], "DNS"

    fabs = buscar_fabricantes(list(unicos), online=cfg.get("fabricantes_online", True))
    for c in unicos.values():
        c.fabricante = fabs.get(c.mac, "")

    res.clientes = list(unicos.values())
    res.aps = sorted({identidad} | identidades_caps | {c.ap for c in res.clientes})
    return res


# --- nombres editados ---

def cargar_nombres():
    try:
        with open(RUTA_NOMBRES) as f:
            return {k.upper(): v for k, v in json.load(f).items()}
    except (OSError, ValueError):
        return {}


def _guardar_nombres(nombres):
    os.makedirs(os.path.dirname(RUTA_NOMBRES), exist_ok=True)
    tmp = RUTA_NOMBRES + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(dict(sorted(nombres.items())), f, ensure_ascii=False, indent=2)
    os.replace(tmp, RUTA_NOMBRES)


def guardar_nombre(cfg, mac, nombre, estatica=False):
    """Guarda el nombre en local y como comentario del lease DHCP en el manager.

    Un lease dinámico pierde el comentario al caducar, así que solo se escribe en el
    router si estatica=True (se convierte antes en reserva estática).
    Nombre vacío = borrar. Devuelve la lista de mensajes para el usuario."""
    if cfg.get("demo"):
        return ["Modo demo: no se guarda nada"]
    mac, nombre = mac.upper(), nombre.strip()
    nombres = cargar_nombres()
    if nombre:
        nombres[mac] = nombre
    else:
        nombres.pop(mac, None)
    _guardar_nombres(nombres)
    msgs = [f"{'Guardado' if nombre else 'Borrado'} en {RUTA_NOMBRES}"]

    def de_la_mac(r):
        return [l for l in r.imprimir("/ip/dhcp-server/lease")
                if l.get("mac-address", "").upper() == mac]

    try:
        with conectar(cfg) as r:
            leases = de_la_mac(r)
            if not leases:
                msgs.append("Sin lease DHCP en el router: solo se guarda en local")
            for l in leases:
                if l.get("dynamic") == "true":
                    if not estatica:
                        msgs.append("Lease dinámico: no se escribe en el router "
                                    "(marca «reserva estática» para guardarlo allí)")
                        continue
                    r.orden("/ip/dhcp-server/lease/make-static", **{".id": l[".id"]})
                    msgs.append(f"Lease {l.get('address')} convertido en reserva estática")
                    l = next((x for x in de_la_mac(r) if x.get("address") == l.get("address")
                              and x.get("dynamic") != "true"), l)
                r.orden("/ip/dhcp-server/lease/set", **{".id": l[".id"], "comment": nombre})
                msgs.append(f"Comentario del lease {l.get('address')} actualizado en {cfg['host']}")
    except (OSError, ErrorRouterOS) as e:
        msgs.append(f"No se pudo escribir en el router: {e}")
    return msgs


def desconectar(cfg, mac):
    """Expulsa a un cliente WiFi borrándolo de la registration-table (manager y,
    si no está allí, del AP configurado en [aps]). Se reconectará por su cuenta,
    normalmente al AP que mejor oiga. Devuelve la lista de mensajes."""
    if cfg.get("demo"):
        return [f"Modo demo: {mac} no se desconecta de verdad"]
    mac = mac.upper()
    rutas = ("/interface/wifi/registration-table", "/interface/wireless/registration-table")

    def expulsar(r, donde):
        hechos = []
        for ruta in rutas:
            for f in _imprimir(r, ruta, None):
                if f.get("mac-address", "").upper() == mac:
                    r.orden(ruta + "/remove", **{".id": f[".id"]})
                    hechos.append(f"Desconectado de {f.get('interface', '?')} en {donde}")
        return hechos

    msgs = []
    try:
        with conectar(cfg) as r:
            msgs = expulsar(r, cfg["host"])
        for nombre, host in cfg["aps"].items():
            if msgs:
                break
            with conectar(cfg, host) as r:
                msgs = expulsar(r, nombre)
    except (OSError, ErrorRouterOS) as e:
        msgs.append(f"No se pudo desconectar: {e}")
    return msgs or [f"{mac} no está en ninguna tabla de clientes WiFi"]


ORDENES = {
    "ap": lambda c: (c.ap.lower(), -(c.senal or -999)),
    "senal": lambda c: -(c.senal or -999),
    "nombre": lambda c: (c.nombre or "~").lower(),
    "ip": lambda c: tuple(int(x) for x in c.ip.split(".")) if c.ip else (999,),
}


# ============================================================================
# Salida en terminal
# Salida en terminal: tabla con caracteres de caja y colores ANSI.
# ============================================================================

COLOR_ANSI = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(txt, codigo):
    return f"\033[{codigo}m{txt}\033[0m" if COLOR_ANSI and codigo else txt


def color_senal_ansi(dbm):
    if dbm is None:
        return ""
    if dbm >= -60:
        return "1;32"
    if dbm >= -70:
        return "1;33"
    if dbm >= -80:
        return "38;5;208"
    return "1;31"


def barra_senal(dbm, ancho=5):
    if dbm is None:
        return " " * ancho
    n = max(0, min(ancho, round((dbm + 90) / 50 * ancho)))
    return "▰" * n + "▱" * (ancho - n)


def _ancho(txt):
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else
               0 if unicodedata.combining(ch) else 1 for ch in txt)


def _recortar(txt, ancho):
    if _ancho(txt) <= ancho:
        return txt
    out = ""
    for ch in txt:
        if _ancho(out + ch) > ancho - 1:
            break
        out += ch
    return out + "…"


def _celda(txt, ancho, der=False, color=""):
    txt = _recortar(txt, ancho)
    hueco = " " * (ancho - _ancho(txt))
    return hueco + _c(txt, color) if der else _c(txt, color) + hueco


def _velocidad(v):
    return f"{v:.0f}" if v is not None else "-"


COLUMNAS_TEXTO = [  # título, ancho mínimo, máximo, derecha
    ("Nombre", 10, 28, False),
    ("IP", 7, 15, False),
    ("MAC", 17, 17, False),
    ("Fabricante", 10, 20, False),
    ("SSID/Puerto", 4, 14, False),
    ("Banda", 9, 11, False),
    ("Señal", 13, 13, True),
    ("TX/RX Mbps", 10, 11, True),
    ("Conectado", 9, 12, True),
]


def _fila_texto(c):
    banda = c.banda + (f" {c.estandar}" if c.estandar else "")
    cable = c.tipo == "cable"
    senal = "" if cable else f"{barra_senal(c.senal)} {c.senal if c.senal is not None else '?':>4}"
    return [
        (c.nombre or "—", "2" if not c.nombre or c.nombre.startswith("(") else
         "1;34" if c.origen_nombre == "editado (local)" else "1"),
        (c.ip or "—", "36" if c.ip else "2"),
        (c.mac, "2"),
        (c.fabricante, "2" if c.fabricante == "MAC privada" else ""),
        (f"⇌ {c.puerto}" if cable else c.ssid, "2" if cable else ""),
        (banda, "35" if c.banda.startswith("2") else "33" if cable else "34" if c.banda else ""),
        (senal, color_senal_ansi(c.senal)),
        ("" if cable else f"{_velocidad(c.tx)}/{_velocidad(c.rx)}", ""),
        (c.conectado, "2"),
    ]


def tabla_texto(res, orden="ap"):
    clientes = sorted(res.clientes, key=ORDENES.get(orden, ORDENES["ap"]))
    filas = [(c, _fila_texto(c)) for c in clientes]

    anchos = []
    for i, (titulo, mn, mx, _) in enumerate(COLUMNAS_TEXTO):
        datos = [_ancho(f[i][0]) for _, f in filas] + [_ancho(titulo), mn]
        anchos.append(min(mx, max(datos)))
    # Ajustar al terminal recortando la columna de nombre
    total = sum(anchos) + 3 * len(anchos) + 1
    sobra = total - shutil.get_terminal_size((160, 40)).columns
    if sobra > 0:
        anchos[0] = max(COLUMNAS_TEXTO[0][1], anchos[0] - sobra)

    def linea(izq, medio, der):
        return _c(izq + medio.join("─" * (a + 2) for a in anchos) + der, "2")

    v = _c("│", "2")
    out = []
    ahora = datetime.now().strftime("%H:%M:%S")
    n_wifi = sum(c.tipo == "wifi" for c in clientes)
    out.append(_c(f" Dispositivos · {n_wifi} por WiFi · {len(clientes) - n_wifi} por cable · {ahora}", "1"))
    out.append(linea("╭", "┬", "╮"))
    out.append(v + v.join(" " + _celda(t, a, d, "1") + " "
                          for (t, _, _, d), a in zip(COLUMNAS_TEXTO, anchos)) + v)

    ap_actual = None
    for c, f in filas:
        if orden == "ap" and c.ap != ap_actual:
            ap_actual = c.ap
            del_ap = [x for x in clientes if x.ap == c.ap]
            n_wifi = sum(x.tipo == "wifi" for x in del_ap)
            n_cable = len(del_ap) - n_wifi
            out.append(linea("├", "┴", "┤"))
            ancho_total = sum(anchos) + 3 * len(anchos) - 1
            partes = ([f"{n_wifi} WiFi"] if n_wifi else []) + ([f"{n_cable} cable"] if n_cable else [])
            titulo = f"{'📡' if n_wifi else '⇌ '} {c.ap}  ({' · '.join(partes)})"
            out.append(v + " " + _celda(titulo, ancho_total - 1, color="1;97") + v)
            out.append(linea("├", "┬", "┤"))
        out.append(v + v.join(" " + _celda(t, a, d, col) + " "
                              for (t, col), a, (_, _, _, d) in zip(f, anchos, COLUMNAS_TEXTO)) + v)
    out.append(linea("╰", "┴", "╯"))

    por_ap = Counter(c.ap for c in clientes)
    por_banda = Counter(c.banda or "?" for c in clientes)
    out.append(" " + " · ".join(f"{k}: {n}" for k, n in sorted(por_ap.items()))
               + "   │   " + " · ".join(f"{k}: {n}" for k, n in sorted(por_banda.items())))
    for a in res.avisos:
        out.append(_c(f" ⚠ {a}", "33"))
    return "\n".join(out)


def mostrar_texto(res, orden="ap", limpiar=False):
    if limpiar and sys.stdout.isatty():
        sys.stdout.write("\033[H\033[2J")
    print(tabla_texto(res, orden))
    sys.stdout.flush()


# ============================================================================
# Interfaz gráfica (PyQt6; solo si está instalado)
# Interfaz gráfica PyQt6.
# ============================================================================

if QT:
    def icono():
        p = QPixmap()
        p.loadFromData(ICONO_SVG.encode(), "SVG")
        return QIcon(p)



    COLUMNAS = ["Equipo MikroTik", "Nombre", "IP", "MAC", "Fabricante", "SSID / Puerto", "Banda", "Señal",
                "TX Mbps", "RX Mbps", "Conectado"]
    (C_AP, C_NOMBRE, C_IP, C_MAC, C_FAB, C_SSID, C_BANDA, C_SENAL, C_TX, C_RX,
     C_CONECTADO) = range(11)

    COLOR_BANDA = {"2,4 GHz": QColor("#b45fd6"), "5 GHz": QColor("#2f80ed"), "6 GHz": QColor("#11a683"),
                   "Cable": QColor("#8a6d3b")}


    def color_senal(dbm):
        if dbm is None:
            return QColor("#999999")
        if dbm >= -60:
            return QColor("#27ae60")
        if dbm >= -70:
            return QColor("#d4a017")
        if dbm >= -80:
            return QColor("#e67e22")
        return QColor("#e74c3c")


    def ip_orden(ip):
        try:
            return tuple(int(x) for x in ip.split("."))
        except ValueError:
            return (999,)


    class Modelo(QAbstractTableModel):
        def __init__(self):
            super().__init__()
            self.clientes = []

        def poner(self, clientes):
            self.beginResetModel()
            self.clientes = clientes
            self.endResetModel()

        def rowCount(self, parent=QModelIndex()):
            return 0 if parent.isValid() else len(self.clientes)

        def columnCount(self, parent=QModelIndex()):
            return len(COLUMNAS)

        def headerData(self, sec, orient, role=Qt.ItemDataRole.DisplayRole):
            if orient == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
                return COLUMNAS[sec]
            return None

        def data(self, idx, role=Qt.ItemDataRole.DisplayRole):
            c = self.clientes[idx.row()]
            col = idx.column()
            if role == Qt.ItemDataRole.DisplayRole:
                return {
                    C_AP: c.ap,
                    C_NOMBRE: c.nombre or "—",
                    C_IP: c.ip or "—",
                    C_MAC: c.mac,
                    C_FAB: c.fabricante,
                    C_SSID: f"⇌ {c.puerto}" if c.tipo == "cable" else c.ssid,
                    C_BANDA: c.banda + (f"  {c.estandar}" if c.estandar else ""),
                    C_SENAL: f"{c.senal} dBm" if c.senal is not None else "?",
                    C_TX: f"{c.tx:.0f}" if c.tx is not None else "" if c.tipo == "cable" else "—",
                    C_RX: f"{c.rx:.0f}" if c.rx is not None else "" if c.tipo == "cable" else "—",
                    C_CONECTADO: c.conectado,
                }[col]
            if role == Qt.ItemDataRole.UserRole:  # valor de ordenación
                return {
                    # Dentro de cada AP, mejor señal primero
                    C_AP: f"{c.ap.lower()}\x00{-(c.senal if c.senal is not None else -999):04d}",
                    C_NOMBRE: (c.nombre or "~").lower(),
                    C_IP: str(ip_orden(c.ip)).zfill(30) if c.ip else "~",
                    C_MAC: c.mac,
                    C_FAB: c.fabricante,
                    C_SSID: c.puerto if c.tipo == "cable" else c.ssid,
                    C_BANDA: c.banda,
                    C_SENAL: c.senal if c.senal is not None else -999,
                    C_TX: c.tx or 0,
                    C_RX: c.rx or 0,
                    C_CONECTADO: c.conectado_s,
                }[col]
            if role == Qt.ItemDataRole.UserRole + 1:
                return c
            if role == Qt.ItemDataRole.ToolTipRole:
                partes = [f"{c.nombre or 'Sin nombre'}"]
                if c.origen_nombre:
                    partes.append(f"Nombre obtenido de: {c.origen_nombre}")
                if c.mac_privada:
                    partes.append("MAC aleatoria (privada)")
                if c.fabricante:
                    partes.append(f"Fabricante: {c.fabricante}")
                partes.append(f"Lease DHCP: {c.lease or 'no'}")
                partes.append(f"Interfaz: {c.interfaz}")
                partes.append(f"TX: {c.tx_txt or '—'}")
                partes.append(f"RX: {c.rx_txt or '—'}")
                return "\n".join(partes)
            if role == Qt.ItemDataRole.ForegroundRole:
                if col in (C_NOMBRE, C_IP) and (not c.nombre if col == C_NOMBRE else not c.ip):
                    return QBrush(QColor("#999999"))
                if col == C_NOMBRE and c.nombre.startswith("("):
                    return QBrush(QColor("#999999"))
                if col == C_NOMBRE and c.origen_nombre == "editado (local)":
                    return QBrush(QColor("#2f80ed"))
                if col == C_MAC or (col == C_FAB and c.fabricante == "MAC privada"):
                    return QBrush(QColor("#888888"))
            if role == Qt.ItemDataRole.FontRole:
                if col == C_NOMBRE and c.nombre and not c.nombre.startswith("("):
                    f = QFont()
                    f.setBold(True)
                    return f
                if col in (C_MAC, C_IP):
                    return QFont("monospace")
            if role == Qt.ItemDataRole.TextAlignmentRole and col in (C_TX, C_RX, C_CONECTADO):
                return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
            return None


    class DelegadoSenal(QStyledItemDelegate):
        """Barras de cobertura coloreadas + valor en dBm."""

        def paint(self, p, opt, idx):
            c = idx.data(Qt.ItemDataRole.UserRole + 1)
            self.initStyleOption(opt, idx)
            opt.text = ""
            opt.widget.style().drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, p, opt.widget)
            if c.tipo == "cable":
                return
            p.save()
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            r = opt.rect.adjusted(8, 5, -6, -5)
            col = color_senal(c.senal)
            nivel = 0 if c.senal is None else max(0, min(5, round((c.senal + 90) / 10)))
            ancho_b, hueco = 5, 2
            for i in range(5):
                alto = r.height() * (i + 1) / 5
                rect = QRectF(r.left() + i * (ancho_b + hueco), r.bottom() - alto, ancho_b, alto)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(col if i < nivel else QColor(128, 128, 128, 60))
                p.drawRoundedRect(rect, 1.5, 1.5)
            seleccionada = opt.state & QStyle.StateFlag.State_Selected
            p.setPen(opt.palette.highlightedText().color() if seleccionada else col)
            f = p.font()
            f.setBold(True)
            p.setFont(f)
            texto = f"{c.senal} dBm" if c.senal is not None else "?"
            p.drawText(r.adjusted(5 * (ancho_b + hueco) + 6, 0, 0, 0),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, texto)
            p.restore()

        def sizeHint(self, opt, idx):
            s = super().sizeHint(opt, idx)
            s.setWidth(s.width() + 50)
            return s


    class DelegadoBanda(QStyledItemDelegate):
        """Píldora coloreada con la banda."""

        def paint(self, p, opt, idx):
            c = idx.data(Qt.ItemDataRole.UserRole + 1)
            self.initStyleOption(opt, idx)
            texto = opt.text
            opt.text = ""
            opt.widget.style().drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, p, opt.widget)
            if not texto.strip():
                return
            p.save()
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            col = COLOR_BANDA.get(c.banda, QColor("#777777"))
            fm = p.fontMetrics()
            w = fm.horizontalAdvance(texto) + 16
            r = QRectF(opt.rect.left() + 6, opt.rect.center().y() - 10, w, 20)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(col)
            p.drawRoundedRect(r, 10, 10)
            p.setPen(QColor("white"))
            p.drawText(r, Qt.AlignmentFlag.AlignCenter, texto)
            p.restore()

        def sizeHint(self, opt, idx):
            s = super().sizeHint(opt, idx)
            s.setWidth(s.width() + 24)
            return s


    class Filtro(QSortFilterProxyModel):
        def __init__(self):
            super().__init__()
            self.ap = ""
            self.texto = ""
            self.cable = True
            self.setSortRole(Qt.ItemDataRole.UserRole)

        def filterAcceptsRow(self, fila, padre):
            c = self.sourceModel().clientes[fila]
            if self.ap and c.ap != self.ap:
                return False
            if not self.cable and c.tipo == "cable":
                return False
            if self.texto:
                t = self.texto.lower()
                return any(t in (v or "").lower() for v in (c.nombre, c.ip, c.mac, c.ssid, c.ap, c.banda, c.puerto,
                                                          c.fabricante))
            return True


    class Lector(QThread):
        listo = pyqtSignal(object)

        def __init__(self, cfg):
            super().__init__()
            self.cfg = cfg

        def run(self):
            try:
                self.listo.emit(recoger(self.cfg))
            except Exception as e:  # noqa: BLE001 — que la ventana no muera por un fallo de red
                self.listo.emit(Resultado(avisos=[f"Error: {e}"]))


    class DialogoConfig(QDialog):
        def __init__(self, cfg):
            super().__init__()
            self.setWindowTitle("Conexión al CAPsMAN")
            lay = QFormLayout(self)
            lay.addRow(QLabel(f"No existe {RUTA_CONFIG}.\nIntroduce los datos del router manager."))
            self.host = QLineEdit(cfg["host"])
            self.user = QLineEdit(cfg["user"])
            self.pw = QLineEdit(cfg["password"])
            self.pw.setEchoMode(QLineEdit.EchoMode.Password)
            self.ssl = QCheckBox("Usar API-SSL (puerto 8729)")
            self.guardar = QCheckBox(f"Guardar en {RUTA_CONFIG} (permisos 600)")
            self.guardar.setChecked(True)
            lay.addRow("Router", self.host)
            lay.addRow("Usuario", self.user)
            lay.addRow("Contraseña", self.pw)
            lay.addRow(self.ssl)
            lay.addRow(self.guardar)
            bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
            bb.accepted.connect(self.accept)
            bb.rejected.connect(self.reject)
            lay.addRow(bb)

        def config(self):
            cfg = config_por_defecto()
            cfg.update(host=self.host.text().strip() or "192.168.1.1", user=self.user.text().strip(),
                       password=self.pw.text(), ssl=self.ssl.isChecked())
            return cfg


    class DialogoNombre(QDialog):
        def __init__(self, padre, c):
            super().__init__(padre)
            self.setWindowTitle("Editar nombre")
            lay = QFormLayout(self)
            lay.addRow(QLabel(f"<b>{c.mac}</b> · {c.ip or 'sin IP'} · {c.ap}"))
            if c.origen_nombre:
                lay.addRow(QLabel(f"Nombre actual obtenido de: {c.origen_nombre}"))
            self.nombre = QLineEdit("" if c.nombre.startswith("(") else c.nombre)
            self.nombre.setPlaceholderText("vacío = borrar el nombre editado")
            self.nombre.selectAll()
            lay.addRow("Nombre", self.nombre)
            self.estatica = QCheckBox("Convertir el lease en reserva estática para guardarlo en el router")
            self.estatica.setVisible(c.lease == "dinámico")
            lay.addRow(self.estatica)
            if c.lease == "":
                lay.addRow(QLabel("Sin lease DHCP en el router: se guardará solo en local."))
            bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
            bb.accepted.connect(self.accept)
            bb.rejected.connect(self.reject)
            lay.addRow(bb)
            self.resize(460, self.sizeHint().height())


    class DialogoHerramienta(QDialog):
        """Ejecuta ping/nmap contra un dispositivo y muestra la salida en vivo."""

        def __init__(self, padre, herramienta, c):
            super().__init__(padre)
            titulo, self.orden = HERRAMIENTAS[herramienta]
            self.orden = [a.format(ip=c.ip) for a in self.orden]
            self.setWindowTitle(f"{titulo} — {c.nombre or c.mac} ({c.ip})")
            self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
            self.resize(720, 420)
            lay = QVBoxLayout(self)
            self.salida = QPlainTextEdit()
            self.salida.setReadOnly(True)
            self.salida.setFont(QFont("monospace"))
            lay.addWidget(self.salida)
            botones = QHBoxLayout()
            self.estado = QLabel()
            self.repetir = QPushButton("⟳  Repetir")
            self.parar = QPushButton("■  Parar")
            cerrar = QPushButton("Cerrar")
            botones.addWidget(self.estado, 1)
            for b in (self.repetir, self.parar, cerrar):
                botones.addWidget(b)
            lay.addLayout(botones)

            self.proc = QProcess(self)
            self.proc.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
            self.proc.readyReadStandardOutput.connect(self._leer)
            self.proc.finished.connect(self._fin)
            self.proc.errorOccurred.connect(self._error)
            self.repetir.clicked.connect(self.lanzar)
            self.parar.clicked.connect(self.proc.kill)
            cerrar.clicked.connect(self.close)
            self.lanzar()

        def lanzar(self):
            if self.proc.state() != QProcess.ProcessState.NotRunning:
                return
            self.salida.appendPlainText(f"$ {' '.join(self.orden)}")
            self.salida.appendPlainText("")  # la salida empieza en un párrafo nuevo
            self.estado.setText("En marcha…")
            self.repetir.setEnabled(False)
            self.parar.setEnabled(True)
            self.proc.start(self.orden[0], self.orden[1:])

        def _leer(self):
            texto = bytes(self.proc.readAllStandardOutput()).decode(errors="replace")
            self.salida.moveCursor(self.salida.textCursor().MoveOperation.End)
            self.salida.insertPlainText(texto)
            self.salida.ensureCursorVisible()

        def _fin(self, codigo, _estado):
            self.estado.setText(f"Terminado (código {codigo})")
            self.repetir.setEnabled(True)
            self.parar.setEnabled(False)
            self.salida.appendPlainText("")

        def _error(self, err):
            if err == QProcess.ProcessError.FailedToStart:
                self.salida.appendPlainText(f"No se pudo ejecutar «{self.orden[0]}». ¿Está instalado?")
                self._fin(-1, None)

        def closeEvent(self, ev):
            if self.proc.state() != QProcess.ProcessState.NotRunning:
                self.proc.kill()
                self.proc.waitForFinished(1000)
            super().closeEvent(ev)


    class Ventana(QMainWindow):
        def __init__(self, cfg, intervalo=10, cable=True):
            super().__init__()
            self.cfg = cfg
            self.lector = None
            self.pendiente = ""  # mensaje a mostrar tras el próximo refresco
            self.setWindowTitle(f"Dispositivos de la red — {cfg['host']}")
            self.resize(1250, 680)

            central = QWidget()
            self.setCentralWidget(central)
            lay = QVBoxLayout(central)
            lay.setContentsMargins(12, 10, 12, 6)

            # Cabecera: resumen
            self.resumen = QLabel()
            self.resumen.setTextFormat(Qt.TextFormat.RichText)
            self.resumen.setStyleSheet("font-size: 13px;")
            lay.addWidget(self.resumen)

            # Barra de herramientas
            barra = QHBoxLayout()
            self.buscar = QLineEdit()
            self.buscar.setPlaceholderText("Buscar nombre, IP, MAC…")
            self.buscar.setClearButtonEnabled(True)
            self.combo_ap = QComboBox()
            self.combo_ap.addItem("Todos los equipos", "")
            self.auto = QSpinBox()
            self.auto.setRange(0, 3600)
            self.auto.setValue(intervalo)
            self.auto.setSuffix(" s")
            self.auto.setSpecialValueText("manual")
            self.auto.setToolTip("Auto-refresco (0 = manual)")
            self.boton = QPushButton("⟳  Refrescar")
            self.boton.setShortcut("F5")
            self.desconectar = QPushButton("⏏  Desconectar")
            self.desconectar.setShortcut("Del")
            self.desconectar.setToolTip("Expulsar de la WiFi a los dispositivos seleccionados (Supr).\n"
                                        "Se reconectan solos, normalmente al AP que mejor oigan.")
            self.desconectar.setEnabled(False)
            self.ping = QPushButton("Ping")
            self.ping.setShortcut("Ctrl+P")
            self.ping.setToolTip("Ping al dispositivo seleccionado (Ctrl+P)")
            self.nmap = QPushButton("Nmap")
            self.nmap.setShortcut("Ctrl+M")
            self.nmap.setToolTip("Escaneo rápido de puertos (100 más comunes) del seleccionado (Ctrl+M)")
            for b in (self.ping, self.nmap):
                b.setEnabled(False)
            barra.addWidget(self.buscar, 3)
            barra.addWidget(self.combo_ap, 1)
            self.ver_cable = QCheckBox("Cableados")
            self.ver_cable.setChecked(cable)
            self.ver_cable.setToolTip("Mostrar también los dispositivos conectados por cable")
            barra.addWidget(self.ver_cable)
            barra.addStretch()
            barra.addWidget(QLabel("Auto-refresco:"))
            barra.addWidget(self.auto)
            barra.addWidget(self.ping)
            barra.addWidget(self.nmap)
            barra.addWidget(self.desconectar)
            barra.addWidget(self.boton)
            lay.addLayout(barra)

            # Tabla
            self.modelo = Modelo()
            self.filtro = Filtro()
            self.filtro.setSourceModel(self.modelo)
            t = self.tabla = QTableView()
            t.setModel(self.filtro)
            t.setSortingEnabled(True)
            t.sortByColumn(C_AP, Qt.SortOrder.AscendingOrder)
            t.setAlternatingRowColors(True)
            t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            t.verticalHeader().setVisible(False)
            t.verticalHeader().setDefaultSectionSize(30)
            t.setShowGrid(False)
            t.setFrameShape(QFrame.Shape.NoFrame)
            t.setItemDelegateForColumn(C_SENAL, DelegadoSenal(t))
            t.setItemDelegateForColumn(C_BANDA, DelegadoBanda(t))
            h = t.horizontalHeader()
            h.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
            h.setStretchLastSection(True)
            h.setSectionsMovable(True)
            h.setHighlightSections(False)
            # Anchos y orden de columnas recordados entre sesiones
            self.ajustes = QSettings("zener", "mtkwifi")
            self.columnas_ajustadas = h.restoreState(self.ajustes.value("cabecera2", b""))
            if self.ajustes.value("geometria"):
                self.restoreGeometry(self.ajustes.value("geometria"))
            t.setStyleSheet("""
                QTableView { font-size: 13px; }
                QTableView::item { padding: 0 8px; }
                QHeaderView::section { padding: 6px 8px; font-weight: bold; border: none;
                                       border-bottom: 2px solid palette(mid); }
            """)
            lay.addWidget(t)
            self.statusBar()

            self.buscar.textChanged.connect(self._filtrar)
            self.combo_ap.currentIndexChanged.connect(self._filtrar)
            self.ver_cable.toggled.connect(self._filtrar)
            self.boton.clicked.connect(self.refrescar)
            self.desconectar.clicked.connect(self._desconectar)
            self.ping.clicked.connect(lambda: self._herramienta("ping"))
            self.nmap.clicked.connect(lambda: self._herramienta("nmap"))
            t.selectionModel().selectionChanged.connect(self._seleccion)
            self.auto.valueChanged.connect(self._programar)
            t.doubleClicked.connect(self._doble_clic)
            t.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            t.customContextMenuRequested.connect(self._menu)
            editar = QAction("Editar nombre", self)
            editar.setShortcut("F2")
            editar.triggered.connect(lambda: self._editar(self.tabla.currentIndex()))
            self.addAction(editar)

            self.temporizador = QTimer(self)
            self.temporizador.timeout.connect(self.refrescar)
            self._programar()
            self.refrescar()

        def _programar(self):
            self.temporizador.stop()
            if self.auto.value():
                self.temporizador.start(self.auto.value() * 1000)

        def _filtrar(self):
            self.filtro.texto = self.buscar.text()
            self.filtro.ap = self.combo_ap.currentData() or ""
            self.filtro.cable = self.ver_cable.isChecked()
            self.filtro.invalidateFilter()

        def _doble_clic(self, idx):
            if idx.column() == C_NOMBRE:
                self._editar(idx)
            else:
                self._copiar(idx)

        def _menu(self, pos):
            idx = self.tabla.indexAt(pos)
            if not idx.isValid():
                return
            m = QMenu(self)
            m.addAction("Editar nombre…  (F2)", lambda: self._editar(idx))
            m.addAction(f"Copiar «{idx.data()}»", lambda: self._copiar(idx))
            c = idx.data(Qt.ItemDataRole.UserRole + 1)
            for clave, atajo in (("ping", "Ctrl+P"), ("nmap", "Ctrl+M")):
                a = m.addAction(f"{HERRAMIENTAS[clave][0]}  ({atajo})",
                                lambda clave=clave: self._herramienta(clave, c))
                a.setEnabled(bool(c.ip))
            a = m.addAction("Desconectar de la WiFi  (Supr)", self._desconectar)
            a.setEnabled(bool(self._seleccionados_wifi()))
            m.addSeparator()
            m.addAction("Ajustar columnas al contenido", self._ajustar_columnas)
            m.exec(self.tabla.viewport().mapToGlobal(pos))

        def _seleccionados(self):
            filas = self.tabla.selectionModel().selectedRows()
            return [i.data(Qt.ItemDataRole.UserRole + 1) for i in filas]

        def _seleccionados_wifi(self):
            return [c for c in self._seleccionados() if c.tipo == "wifi"]

        def _seleccion(self):
            self.desconectar.setEnabled(bool(self._seleccionados_wifi()))
            con_ip = any(c.ip for c in self._seleccionados())
            self.ping.setEnabled(con_ip)
            self.nmap.setEnabled(con_ip)

        def _herramienta(self, clave, c=None):
            destinos = [c] if c else [x for x in self._seleccionados() if x.ip]
            for d in destinos:
                DialogoHerramienta(self, clave, d).show()

        def _desconectar(self):
            clientes = self._seleccionados_wifi()
            if not clientes:
                return
            lista = "\n".join(f"• {c.nombre or c.mac} ({c.ip or c.mac}) en {c.ap}" for c in clientes)
            r = QMessageBox.question(
                self, "Desconectar",
                f"¿Expulsar de la WiFi a estos dispositivos?\n\n{lista}\n\n"
                "Se reconectarán solos, normalmente al AP con mejor señal.")
            if r != QMessageBox.StandardButton.Yes:
                return
            QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
            try:
                msgs = [m for c in clientes for m in desconectar(self.cfg, c.mac)]
            finally:
                QApplication.restoreOverrideCursor()
            if any(m.startswith("No se pudo") for m in msgs):
                QMessageBox.warning(self, "Desconectar", "\n".join(msgs))
            self.pendiente = " · ".join(msgs)
            self.refrescar()
            # Volver a mirar cuando haya dado tiempo a reconectar
            QTimer.singleShot(8000, self.refrescar)

        def _ajustar_columnas(self):
            self.tabla.resizeColumnsToContents()
            h = self.tabla.horizontalHeader()
            # Si no cabe, se recortan las columnas de texto libre (el resto son datos
            # de ancho fijo); lo que quede cortado se lee en el tooltip
            for col, minimo in ((C_FAB, 130), (C_NOMBRE, 140)):
                sobra = h.length() - self.tabla.viewport().width()
                if sobra > 0:
                    h.resizeSection(col, max(minimo, h.sectionSize(col) - sobra))

        def closeEvent(self, ev):
            self.ajustes.setValue("cabecera2", self.tabla.horizontalHeader().saveState())
            self.ajustes.setValue("geometria", self.saveGeometry())
            super().closeEvent(ev)

        def _editar(self, idx):
            if not idx.isValid():
                return
            c = idx.data(Qt.ItemDataRole.UserRole + 1)
            dlg = DialogoNombre(self, c)
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return
            QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
            try:
                msgs = guardar_nombre(self.cfg, c.mac, dlg.nombre.text(), dlg.estatica.isChecked())
            except OSError as e:
                msgs = [f"Error al guardar: {e}"]
            finally:
                QApplication.restoreOverrideCursor()
            if any(m.startswith(("No se pudo", "Error")) for m in msgs):
                QMessageBox.warning(self, "Editar nombre", "\n".join(msgs))
            self.pendiente = " · ".join(msgs)
            self.refrescar()

        def _copiar(self, idx):
            texto = idx.data()
            QGuiApplication.clipboard().setText(texto)
            self.statusBar().showMessage(f"Copiado: {texto}", 3000)

        def refrescar(self):
            if self.lector and self.lector.isRunning():
                return
            self.boton.setEnabled(False)
            self.statusBar().showMessage("Consultando routers…")
            self.lector = Lector(self.cfg)
            self.lector.listo.connect(self._recibido)
            self.lector.start()

        def _recibido(self, res):
            self.boton.setEnabled(True)
            marcados = {c.mac for c in self._seleccionados()}
            foco = self.tabla.currentIndex().data(Qt.ItemDataRole.UserRole + 1)
            self.modelo.poner(res.clientes)
            if not self.columnas_ajustadas and res.clientes:
                # Diferido: la primera vez la ventana aún no tiene su tamaño final
                QTimer.singleShot(0, self._ajustar_columnas)
                self.columnas_ajustadas = True

            actual = self.combo_ap.currentData()
            self.combo_ap.blockSignals(True)
            self.combo_ap.clear()
            self.combo_ap.addItem("Todos los equipos", "")
            cuenta = Counter(c.ap for c in res.clientes)
            for ap in sorted(set(res.aps) | set(cuenta)):
                self.combo_ap.addItem(f"{ap} ({cuenta.get(ap, 0)})", ap)
            i = self.combo_ap.findData(actual)
            self.combo_ap.setCurrentIndex(max(0, i))
            self.combo_ap.blockSignals(False)
            self._filtrar()

            # El refresco reinicia el modelo: recuperar la selección por MAC
            sel = self.tabla.selectionModel()
            for fila in range(self.filtro.rowCount()):
                idx = self.filtro.index(fila, 0)
                c = idx.data(Qt.ItemDataRole.UserRole + 1)
                if c.mac in marcados:
                    sel.select(idx, QItemSelectionModel.SelectionFlag.Select
                               | QItemSelectionModel.SelectionFlag.Rows)
                if foco and c.mac == foco.mac:
                    sel.setCurrentIndex(idx, QItemSelectionModel.SelectionFlag.NoUpdate)
            self._seleccion()

            def chip(texto, color):
                return (f"<span style='background:{color}; color:white; border-radius:8px;'>"
                        f"&nbsp;{texto}&nbsp;</span>")

            bandas = Counter(c.banda or "?" for c in res.clientes)
            n_wifi = sum(c.tipo == "wifi" for c in res.clientes)
            partes = [f"<b style='font-size:16px'>{n_wifi}</b> por WiFi · "
                      f"<b style='font-size:16px'>{len(res.clientes) - n_wifi}</b> por cable"]
            partes.append(" ".join(chip(f"{ap}: {n}", "#555") for ap, n in sorted(cuenta.items())))
            partes.append(" ".join(chip(f"{b}: {n}", COLOR_BANDA.get(b, QColor('#777')).name())
                                   for b, n in sorted(bandas.items())))
            self.resumen.setText("&nbsp;&nbsp;&nbsp;".join(partes))

            hora = datetime.now().strftime("%H:%M:%S")
            if res.avisos:
                self.statusBar().showMessage(f"{hora} · ⚠ " + " | ".join(res.avisos))
            else:
                self.statusBar().showMessage(f"Actualizado {hora}")
            if self.pendiente:
                self.statusBar().showMessage(f"{hora} · {self.pendiente}", 10000)
                self.pendiente = ""


    def ejecutar(cfg, intervalo=10, cable=True):
        app = QApplication(sys.argv)
        app.setApplicationName("mtkwifi")
        # Textos estándar de Qt (Guardar, Cancelar, Sí…) en el idioma del sistema
        traductor = QTranslator(app)
        if traductor.load(QLocale.system(), "qtbase", "_",
                          QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)):
            app.installTranslator(traductor)
        app.setApplicationDisplayName("Dispositivos de la red")
        app.setDesktopFileName("mtkwifi")  # en Wayland el icono sale del .desktop
        app.setWindowIcon(icono())
        _ctrl_c(app)
        if cfg is None:
            dlg = DialogoConfig(config_por_defecto())
            if dlg.exec() != QDialog.DialogCode.Accepted:
                return 1
            cfg = dlg.config()
            if dlg.guardar.isChecked():
                try:
                    guardar_config(cfg)
                except OSError as e:
                    QMessageBox.warning(None, "mtkwifi", f"No se pudo guardar la configuración:\n{e}")
        v = Ventana(cfg, intervalo, cable)
        v.show()
        codigo = app.exec()
        if v.lector and v.lector.isRunning():
            # Consulta a medias (hasta 5 s de timeout de red): salir sin esperarla.
            # Destruir un QThread vivo aborta el proceso, así que se sale a pelo;
            # los ajustes ya se guardaron en closeEvent.
            sys.stdout.flush()
            os._exit(codigo)
        return codigo


    def _ctrl_c(app):
        """Ctrl+C en la consola cierra la aplicación.

        Mientras Qt está en su bucle de eventos Python no ejecuta los manejadores de
        señales; un temporizador vacío le devuelve el control cada 200 ms para que lo
        haga. El primer Ctrl+C cierra las ventanas (guardando ajustes); el segundo mata."""
        estado = {"pedido": False}

        def manejador(*_):
            if estado["pedido"]:
                os._exit(130)
            estado["pedido"] = True
            app.closeAllWindows()  # también cierra diálogos modales abiertos
            app.quit()

        signal.signal(signal.SIGINT, manejador)
        t = QTimer(app)
        t.timeout.connect(lambda: None)
        t.start(200)


# ============================================================================
# Programa principal
# ============================================================================

#!/usr/bin/env python3
"""Lista los dispositivos de la red MikroTik (CAPsMAN wifi v7): WiFi con AP, banda, velocidad y señal; y cableados con su puerto.

Abre una ventana si hay entorno gráfico y PyQt6; con -t fuerza el modo texto.
"""





def hay_grafico():
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    try:
        pass
    except ImportError:
        return False
    return QT


RE_MAC = r"([0-9A-F]{2}:){5}[0-9A-F]{2}"
RE_IP = r"\d+\.\d+\.\d+\.\d+"


def buscar(cfg, quien):
    """Dispositivo conectado por IP, MAC o nombre actual; None si no hay uno único."""
    res = recoger(cfg)
    q = quien.upper().replace("-", ":")
    encontrados = [c for c in res.clientes
                   if q == c.mac or quien == c.ip or quien.lower() == c.nombre.lower()]
    if len(encontrados) != 1:
        print(f"No encuentro un único dispositivo con IP, MAC o nombre «{quien}»", file=sys.stderr)
        return None
    return encontrados[0]


def poner_nombre(cfg, quien, nombre, estatica):
    mac = quien.upper().replace("-", ":")
    if not re.fullmatch(RE_MAC, mac):
        c = buscar(cfg, quien)
        if c is None:
            return 1
        mac = c.mac
    for m in guardar_nombre(cfg, mac, nombre, estatica):
        print(f"{mac}: {m}")
    return 0


def herramienta(cfg, clave, quien):
    """Ejecuta ping/nmap (las mismas órdenes que la ventana) sustituyendo el proceso."""
    ip = quien if re.fullmatch(RE_IP, quien) else None
    if ip is None:
        c = buscar(cfg, quien)
        if c is None or not c.ip:
            if c is not None:
                print(f"{quien} no tiene IP conocida", file=sys.stderr)
            return 1
        ip = c.ip
        print(f"{c.nombre or c.mac} → {ip}")
    orden = [a.format(ip=ip) for a in HERRAMIENTAS[clave][1]]
    print("$", " ".join(orden), flush=True)
    try:
        os.execvp(orden[0], orden)
    except FileNotFoundError:
        print(f"No se encuentra «{orden[0]}»", file=sys.stderr)
        return 1


CONFIG_EJEMPLO = """# Copiar a ~/.config/mtkwifi.ini y dejarlo con permisos 600:
#   mtkwifi.py --config-ejemplo > ~/.config/mtkwifi.ini && chmod 600 ~/.config/mtkwifi.ini
#
# Se recomienda un usuario de solo lectura en cada router:
#   /user add name=mtkwifi group=read password=...

[manager]
host = 192.168.1.1
user = mtkwifi
password = CAMBIAR
# 8728 = API, 8729 = API-SSL (poner ssl = yes)
port = 8728
ssl = no

# Opcional. Solo hace falta si el CAPsMAN no muestra los clientes de los APs.
# Se usan las mismas credenciales que el manager.
[aps]
# ap-salon = 192.168.1.2

# Fabricante por MAC: se busca en las bases OUI locales (nmap, hwdata) y, si no
# aparece, en api.macvendors.com (solo se envía el prefijo de 3 bytes).
# Los resultados se guardan en ~/.cache/mtkwifi/fabricantes.json.
[fabricantes]
online = yes
"""


def instalar():
    """Lanzador en el menú del escritorio e icono, para el usuario actual."""
    base = os.path.expanduser("~/.local/share")
    dir_icono = os.path.join(base, "icons/hicolor/scalable/apps")
    dir_apps = os.path.join(base, "applications")
    os.makedirs(dir_icono, exist_ok=True)
    os.makedirs(dir_apps, exist_ok=True)
    with open(os.path.join(dir_icono, "mtkwifi.svg"), "w") as f:
        f.write(ICONO_SVG + "\n")
    programa = os.path.realpath(__file__)
    with open(os.path.join(dir_apps, "mtkwifi.desktop"), "w") as f:
        f.write(f"""[Desktop Entry]
Type=Application
Name=Dispositivos de la red
GenericName=Clientes WiFi MikroTik
Comment=Dispositivos WiFi y por cable de la red MikroTik (CAPsMAN)
Exec={sys.executable} {programa}
Icon=mtkwifi
Terminal=false
Categories=Network;Monitor;
Keywords=wifi;mikrotik;capsman;red;
StartupWMClass=mtkwifi
""")
    print(f"Instalado: {dir_apps}/mtkwifi.desktop y {dir_icono}/mtkwifi.svg")
    return 0


def main():
    global RUTA_CONFIG
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("-t", "--texto", action="store_true", help="forzar modo texto")
    ap.add_argument("--demo", action="store_true",
                    help="usar una red inventada (sin conectar a ningún router)")
    ap.add_argument("--json", action="store_true", help="salida JSON (implica texto)")
    ap.add_argument("-w", "--watch", type=int, metavar="N", default=0,
                    help="texto: refrescar cada N segundos; GUI: intervalo de auto-refresco")
    ap.add_argument("-o", "--orden", choices=sorted(ORDENES), default="ap",
                    help="orden de la tabla de texto (por defecto ap)")
    ap.add_argument("-W", "--solo-wifi", action="store_true",
                    help="no mostrar los dispositivos conectados por cable")
    ap.add_argument("-n", "--nombre", nargs=2, metavar=("MAC|IP", "NOMBRE"),
                    help='poner nombre a un dispositivo ("" para borrarlo) y salir')
    ap.add_argument("--estatica", action="store_true",
                    help="con --nombre: si el lease es dinámico, convertirlo en reserva "
                         "estática para guardar el nombre también en el router")
    ap.add_argument("--ping", metavar="IP|MAC|NOMBRE", help="hacer ping a un dispositivo y salir")
    ap.add_argument("--nmap", metavar="IP|MAC|NOMBRE",
                    help="escaneo rápido de puertos (nmap -Pn -F -T4) y salir")
    ap.add_argument("--instalar", action="store_true",
                    help="crear el lanzador en el menú del escritorio (con icono) y salir")
    ap.add_argument("--config-ejemplo", action="store_true",
                    help="mostrar un fichero de configuración de ejemplo y salir")
    ap.add_argument("-c", "--config", help=f"fichero de configuración (por defecto {RUTA_CONFIG})")
    args = ap.parse_args()
    if args.instalar:
        return instalar()
    if args.config_ejemplo:
        print(CONFIG_EJEMPLO, end="")
        return 0

    if args.config:
        RUTA_CONFIG = os.path.expanduser(args.config)
    cfg = leer_config()
    if args.demo:
        cfg = dict(config_por_defecto(), demo=True, host="demo")

    if not (args.texto or args.json or args.nombre or args.ping or args.nmap) and hay_grafico():
        return ejecutar(cfg, args.watch or 10, not args.solo_wifi)

    if cfg is None:
        cfg = pedir_config_texto()

    if args.nombre:
        return poner_nombre(cfg, *args.nombre, args.estatica)
    if args.ping or args.nmap:
        return herramienta(cfg, "ping" if args.ping else "nmap", args.ping or args.nmap)

    if args.json:
        res = recoger(cfg, cable=not args.solo_wifi)
        print(json.dumps({"clientes": [c.dict() for c in res.clientes], "avisos": res.avisos},
                         ensure_ascii=False, indent=2))
        return 1 if res.avisos and not res.clientes else 0

    while True:
        res = recoger(cfg, cable=not args.solo_wifi)
        mostrar_texto(res, args.orden, limpiar=bool(args.watch))
        if not args.watch:
            return 1 if res.avisos and not res.clientes else 0
        try:
            time.sleep(args.watch)
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
