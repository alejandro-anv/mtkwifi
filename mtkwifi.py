#!/usr/bin/env python3
"""

Programa autocontenido: solo necesita Python 3 (y PyQt6 para la ventana).
"""

import argparse
import base64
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
                              QTranslator, QLocale, QLibraryInfo, QByteArray, QPointF)
    from PyQt6.QtGui import (QColor, QPainter, QFont, QGuiApplication, QBrush, QAction, QIcon,
                             QPixmap, QPainterPath, QFontMetrics, QFontDatabase, QPalette)
    from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
                                 QTableView, QHeaderView, QLineEdit, QComboBox, QPushButton,
                                 QLabel, QSpinBox, QStyledItemDelegate, QDialog, QFormLayout,
                                 QCheckBox, QDialogButtonBox, QMessageBox, QAbstractItemView,
                                 QFrame, QStyle, QMenu, QPlainTextEdit, QStyleFactory)
    QT = True
except ImportError:
    QT = False

ICONO_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256">
  <rect x="8" y="8" width="240" height="240" rx="44" fill="#000000"/>
  <path d="M 28 122 V 72 A 44 44 0 0 1 72 28 H 228 V 54 H 94 A 22 22 0 0 0 72 76 V 122 Z" fill="#ff9900"/>
  <rect x="28" y="128" width="44" height="40" fill="#cc99cc"/>
  <rect x="28" y="174" width="44" height="54" fill="#9999ff"/>
  <g fill="none" stroke-width="15">
    <path d="M 86.5 126.5 A 104 104 0 0 1 233.5 126.5" stroke="#9999ff"/>
    <path d="M 109.1 149.1 A 72 72 0 0 1 210.9 149.1" stroke="#cc99cc"/>
    <path d="M 131.7 171.7 A 40 40 0 0 1 188.3 171.7" stroke="#ff9900"/>
  </g>
  <circle cx="160" cy="200" r="13" fill="#ffcc99"/>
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



    # Paleta LCARS (la misma que VozFX Desktop)
    L = {
        "fondo": "#000000", "naranja": "#ff9900", "oro": "#ffaa33", "melocoton": "#ffcc99",
        "lavanda": "#cc99cc", "violeta": "#9977cc", "azul": "#9999ff", "cielo": "#88bbff",
        "salmon": "#ff9966", "rojo": "#cc6666", "alerta": "#ff3333", "tostado": "#cc9966",
        "apagado": "#8a7560",
    }
    FUENTE = "Antonio"

    COLUMNAS = ["EQUIPO MIKROTIK", "NOMBRE", "IP", "MAC", "FABRICANTE", "SSID / PUERTO", "BANDA",
                "SEÑAL", "TX MBPS", "RX MBPS", "CONECTADO"]
    (C_AP, C_NOMBRE, C_IP, C_MAC, C_FAB, C_SSID, C_BANDA, C_SENAL, C_TX, C_RX,
     C_CONECTADO) = range(11)

    COLOR_BANDA = {"2,4 GHz": QColor(L["lavanda"]), "5 GHz": QColor(L["azul"]),
                   "6 GHz": QColor(L["cielo"]), "Cable": QColor(L["tostado"])}


    def color_senal(dbm):
        if dbm is None:
            return QColor(L["apagado"])
        if dbm >= -60:
            return QColor(L["cielo"])
        if dbm >= -70:
            return QColor(L["oro"])
        if dbm >= -80:
            return QColor(L["salmon"])
        return QColor(L["alerta"])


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
                    return QBrush(QColor(L["apagado"]))
                if col == C_NOMBRE and c.nombre.startswith("("):
                    return QBrush(QColor(L["apagado"]))
                if col == C_NOMBRE and c.origen_nombre == "editado (local)":
                    return QBrush(QColor(L["cielo"]))
                if col == C_NOMBRE:
                    return QBrush(QColor(L["naranja"]))
                if col == C_FAB and c.fabricante == "MAC privada":
                    return QBrush(QColor(L["apagado"]))
                if col == C_MAC:
                    return QBrush(QColor(L["lavanda"]))
                if col == C_AP:
                    return QBrush(QColor(L["oro"]))
            if role == Qt.ItemDataRole.FontRole:
                if col == C_NOMBRE and c.nombre and not c.nombre.startswith("("):
                    f = QFont()
                    f.setBold(True)
                    return f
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
                p.setBrush(col if i < nivel else QColor(255, 153, 0, 45))
                p.drawRect(rect)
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
            col = COLOR_BANDA.get(c.banda, QColor(L["apagado"]))
            f = QFont(opt.font)
            f.setBold(True)
            p.setFont(f)
            texto = texto.upper()
            w = QFontMetrics(f).horizontalAdvance(texto) + 22
            r = QRectF(opt.rect.left() + 6, opt.rect.center().y() - 10, w, 20)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(col)
            p.drawRoundedRect(r, 10, 10)
            p.setPen(QColor(L["fondo"]))
            p.drawText(r, Qt.AlignmentFlag.AlignCenter, texto)
            p.restore()

        def sizeHint(self, opt, idx):
            s = super().sizeHint(opt, idx)
            s.setWidth(s.width() + 24)
            return s


    def fuente(px, negrita=False):
        f = QFont(FUENTE)
        f.setPixelSize(px)
        f.setBold(negrita)
        return f


    class MarcoLcars(QWidget):
        """Marco LCARS: codo superior (con el título) e inferior (con el estado)
        unidos por la columna lateral, donde van los botones."""
        COL = 150     # ancho de la columna lateral
        BARRA = 24    # grosor de las barras horizontales
        CODO = 72     # alto de cada codo
        HUECO = 6     # separación entre piezas

        def __init__(self, titulo):
            super().__init__()
            self.titulo = titulo.upper()
            self.estado = ""
            self.color_estado = QColor(L["melocoton"])

        def poner_estado(self, texto, alerta=False):
            self.estado = texto.upper()
            self.color_estado = QColor(L["alerta"] if alerta else L["melocoton"])
            self.update()

        def paintEvent(self, ev):
            p = QPainter(self)
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            p.fillRect(self.rect(), QColor(L["fondo"]))
            self._codo(p, False, QColor(L["naranja"]), self.titulo, QColor(L["naranja"]), 28)
            self._codo(p, True, QColor(L["violeta"]), self.estado, self.color_estado, 20)

        def _codo(self, p, abajo, color, texto, color_texto, px):
            w, h = self.width(), self.height()
            C, B, K, R, r = self.COL, self.BARRA, self.CODO, 44, 22
            f = fuente(px, True)
            tw = QFontMetrics(f).horizontalAdvance(texto) if texto else 0
            tapa = 34
            fin = w - tapa - self.HUECO - (tw + 2 * self.HUECO + 6 if texto else 0)
            # El codo se dibuja como si fuera el superior; el inferior es su reflejo
            camino = QPainterPath()
            camino.moveTo(0, K)
            camino.lineTo(0, R)
            camino.arcTo(QRectF(0, 0, 2 * R, 2 * R), 180, -90)
            camino.lineTo(fin, 0)
            camino.lineTo(fin, B)
            camino.lineTo(C + r, B)
            camino.arcTo(QRectF(C, B, 2 * r, 2 * r), 90, 90)
            camino.lineTo(C, K)
            camino.closeSubpath()
            p.save()
            if abajo:
                p.translate(0, h)
                p.scale(1, -1)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(color)
            p.drawPath(camino)
            # Remate redondeado a la derecha
            p.drawRect(QRectF(w - tapa, 0, tapa - B / 2, B))
            p.drawEllipse(QRectF(w - B, 0, B, B))
            p.restore()
            if texto:
                # El título puede ser más alto que la barra: cuelga hacia dentro
                caja = (QRectF(fin + self.HUECO + 3, h - B, tw + 4, B) if abajo
                        else QRectF(fin + self.HUECO + 3, 0, tw + 4, B + 10))
                p.setFont(f)
                p.setPen(color_texto)
                p.drawText(caja, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, texto)


    class BotonLcars(QPushButton):
        """Bloque de color de la columna lateral: texto abajo a la derecha y el
        atajo de teclado arriba a la izquierda."""

        def __init__(self, texto, color, atajo=""):
            super().__init__(texto.upper())
            self.color = QColor(color)
            self.atajo = atajo
            if atajo:
                self.setShortcut(atajo)
            self.setFixedHeight(50)
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self.setFocusPolicy(Qt.FocusPolicy.NoFocus)

        def enterEvent(self, ev):
            self.update()
            super().enterEvent(ev)

        def leaveEvent(self, ev):
            self.update()
            super().leaveEvent(ev)

        def paintEvent(self, ev):
            p = QPainter(self)
            c = QColor(self.color)
            if not self.isEnabled():
                c = c.darker(330)
            elif self.isCheckable() and not self.isChecked():
                c = c.darker(220)
            if self.isEnabled() and self.isDown():
                c = c.lighter(125)
            elif self.isEnabled() and self.underMouse():
                c = c.lighter(112)
            p.fillRect(self.rect(), c)
            p.setPen(QColor(L["fondo"]))
            r = QRectF(self.rect()).adjusted(8, 3, -10, -4)
            p.setFont(fuente(19, True))
            p.drawText(r, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignBottom, self.text())
            if self.atajo:
                p.setFont(fuente(12))
                p.drawText(r, Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop,
                           self.atajo.upper().replace("DEL", "SUPR"))


    class BloqueLcars(QWidget):
        """Relleno de color de la columna lateral (no hace nada)."""

        def __init__(self, color, minimo=20):
            super().__init__()
            self.color = QColor(color)
            self.setMinimumHeight(minimo)

        def paintEvent(self, ev):
            QPainter(self).fillRect(self.rect(), self.color)


    class CabeceraLcars(QWidget):
        """Barra de título de los diálogos: remate, barra y texto."""

        def __init__(self, titulo, color=None):
            super().__init__()
            self.titulo = titulo.upper()
            self.color = QColor(color or L["naranja"])
            self.setFixedHeight(30)

        def paintEvent(self, ev):
            p = QPainter(self)
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            w, h, B = self.width(), self.height(), 18
            f = fuente(22, True)
            tw = QFontMetrics(f).horizontalAdvance(self.titulo)
            y = (h - B) / 2
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(self.color)
            p.drawEllipse(QRectF(0, y, B, B))
            p.drawRect(QRectF(B / 2, y, w - tw - 24 - B / 2, B))
            p.setFont(f)
            p.setPen(self.color)
            p.drawText(QRectF(w - tw - 4, 0, tw + 4, h),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, self.titulo)


    def pildora(texto, color, px=15):
        e = QLabel(texto.upper())
        e.setStyleSheet(f"background:{color}; color:{L['fondo']}; border-radius:11px; "
                        f"padding:1px 12px; font-family:{FUENTE}; font-weight:bold; "
                        f"font-size:{px}px;")
        return e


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
            lay.addRow(CabeceraLcars("Conexión al CAPsMAN"))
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
            lay.addRow(CabeceraLcars("Editar nombre", L["melocoton"]))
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
            self.resize(720, 440)
            lay = QVBoxLayout(self)
            lay.addWidget(CabeceraLcars(f"{titulo} · {c.ip}",
                                        L["cielo"] if herramienta == "ping" else L["azul"]))
            self.salida = QPlainTextEdit()
            self.salida.setReadOnly(True)
            lay.addWidget(self.salida)
            botones = QHBoxLayout()
            self.estado = QLabel()
            self.repetir = QPushButton("Repetir")
            self.parar = QPushButton("Parar")
            self.parar.setObjectName("peligro")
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

            # Marco LCARS: columna lateral con los botones y, a la derecha, el contenido
            self.marco = MarcoLcars(f"mtkwifi · dispositivos de la red · {cfg['host']}")
            self.setCentralWidget(self.marco)
            fila = QHBoxLayout(self.marco)
            fila.setContentsMargins(0, 0, 0, 0)
            fila.setSpacing(0)
            lateral = QVBoxLayout()
            lateral.setSpacing(MarcoLcars.HUECO)
            lateral.setContentsMargins(0, MarcoLcars.CODO + MarcoLcars.HUECO, 0,
                                       MarcoLcars.CODO + MarcoLcars.HUECO)
            columna = QWidget()
            columna.setFixedWidth(MarcoLcars.COL)
            columna.setLayout(lateral)
            columna.setStyleSheet("background: transparent;")
            fila.addWidget(columna)
            lay = QVBoxLayout()
            lay.setContentsMargins(16, MarcoLcars.BARRA + 14, 12, MarcoLcars.BARRA + 14)
            lay.setSpacing(10)
            fila.addLayout(lay, 1)

            self.boton = BotonLcars("Refrescar", L["naranja"], "F5")
            self.editar = BotonLcars("Editar nombre", L["melocoton"], "F2")
            self.ping = BotonLcars("Ping", L["cielo"], "Ctrl+P")
            self.ping.setToolTip("Ping al dispositivo seleccionado")
            self.nmap = BotonLcars("Nmap", L["azul"], "Ctrl+M")
            self.nmap.setToolTip("Escaneo rápido de puertos (100 más comunes) del seleccionado")
            self.desconectar = BotonLcars("Desconectar", L["rojo"], "Del")
            self.desconectar.setToolTip("Expulsar de la WiFi a los dispositivos seleccionados.\n"
                                        "Se reconectan solos, normalmente al AP que mejor oigan.")
            self.ver_cable = BotonLcars("Cableados", L["lavanda"])
            self.ver_cable.setCheckable(True)
            self.ver_cable.setChecked(cable)
            self.ver_cable.setToolTip("Mostrar también los dispositivos conectados por cable")
            for b in (self.editar, self.ping, self.nmap, self.desconectar):
                b.setEnabled(False)
            for b in (self.boton, self.editar, self.ping, self.nmap, self.desconectar, self.ver_cable):
                lateral.addWidget(b)
            lateral.addWidget(BloqueLcars(L["tostado"]), 1)
            lateral.addWidget(BloqueLcars(L["oro"], 34))

            # Resumen: totales y píldoras por equipo y banda
            self.resumen = QHBoxLayout()
            self.resumen.setSpacing(6)
            lay.addLayout(self.resumen)

            # Barra de búsqueda y filtros
            barra = QHBoxLayout()
            barra.setSpacing(10)
            self.buscar = QLineEdit()
            self.buscar.setPlaceholderText("BUSCAR NOMBRE, IP, MAC, FABRICANTE…")
            self.buscar.setClearButtonEnabled(True)
            self.combo_ap = QComboBox()
            self.combo_ap.addItem("Todos los equipos", "")
            self.auto = QSpinBox()
            self.auto.setRange(0, 3600)
            self.auto.setValue(intervalo)
            self.auto.setSuffix(" S")
            self.auto.setSpecialValueText("MANUAL")
            self.auto.setToolTip("Auto-refresco en segundos (0 = manual; rueda o teclado para cambiarlo)")
            barra.addWidget(self.buscar, 3)
            barra.addWidget(self.combo_ap, 1)
            etiqueta = QLabel("AUTO-REFRESCO")
            etiqueta.setStyleSheet(f"color:{L['lavanda']}; font-weight:bold;")
            barra.addWidget(etiqueta)
            barra.addWidget(self.auto)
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
            t.verticalHeader().setDefaultSectionSize(32)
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
            lay.addWidget(t)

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
            self.editar.clicked.connect(lambda: self._editar(self.tabla.currentIndex()))
            self._ultimo_estado = ("", False)
            self._reloj_estado = QTimer(self)
            self._reloj_estado.setSingleShot(True)
            self._reloj_estado.timeout.connect(lambda: self.marco.poner_estado(*self._ultimo_estado))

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

        def _estado(self, texto, ms=0, alerta=False):
            """Mensaje en la barra inferior; con ms, vuelve al anterior pasado ese tiempo."""
            self.marco.poner_estado(texto, alerta)
            if ms:
                self._reloj_estado.start(ms)
            else:
                self._ultimo_estado = (texto, alerta)

        def _seleccion(self):
            self.desconectar.setEnabled(bool(self._seleccionados_wifi()))
            self.editar.setEnabled(bool(self._seleccionados()))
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
            self._estado(f"Copiado: {texto}", 3000)

        def refrescar(self):
            if self.lector and self.lector.isRunning():
                return
            self.boton.setEnabled(False)
            self._estado("Consultando routers…", 60000)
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

            # Resumen: se rehace entero en cada refresco
            while self.resumen.count():
                w = self.resumen.takeAt(0).widget()
                if w:
                    w.deleteLater()
            bandas = Counter(c.banda or "?" for c in res.clientes)
            n_wifi = sum(c.tipo == "wifi" for c in res.clientes)
            total = QLabel(f"{n_wifi} WIFI · {len(res.clientes) - n_wifi} CABLE")
            total.setStyleSheet(f"color:{L['naranja']}; font-size:26px; font-weight:bold; "
                                "padding-right:10px;")
            self.resumen.addWidget(total)
            tonos = [L["oro"], L["melocoton"], L["salmon"], L["tostado"], L["violeta"]]
            for i, (ap, n) in enumerate(sorted(cuenta.items())):
                self.resumen.addWidget(pildora(f"{ap} {n}", tonos[i % len(tonos)]))
            self.resumen.addSpacing(14)
            for b, n in sorted(bandas.items()):
                self.resumen.addWidget(pildora(f"{b} {n}", COLOR_BANDA.get(b, QColor(L["apagado"])).name()))
            self.resumen.addStretch()

            hora = datetime.now().strftime("%H:%M:%S")
            if res.avisos:
                self._estado(f"{hora} · ⚠ " + " | ".join(res.avisos), alerta=True)
            else:
                self._estado(f"Actualizado {hora}")
            if self.pendiente:
                self._estado(f"{hora} · {self.pendiente}", 10000)
                self.pendiente = ""


    def aplicar_estilo(app):
        """Tema LCARS: fuente Antonio incrustada, fondo negro y paleta de colores."""
        for datos_ttf in (FUENTE_ANTONIO_400, FUENTE_ANTONIO_700):
            QFontDatabase.addApplicationFontFromData(QByteArray(base64.b64decode(datos_ttf)))
        app.setStyle(QStyleFactory.create("Fusion"))
        pal = QPalette()
        for rol, color in [
                (QPalette.ColorRole.Window, L["fondo"]), (QPalette.ColorRole.Base, L["fondo"]),
                (QPalette.ColorRole.AlternateBase, "#0f0b06"), (QPalette.ColorRole.Button, L["naranja"]),
                (QPalette.ColorRole.WindowText, L["melocoton"]), (QPalette.ColorRole.Text, L["melocoton"]),
                (QPalette.ColorRole.ButtonText, L["fondo"]), (QPalette.ColorRole.Highlight, L["lavanda"]),
                (QPalette.ColorRole.HighlightedText, L["fondo"]), (QPalette.ColorRole.ToolTipBase, L["fondo"]),
                (QPalette.ColorRole.ToolTipText, L["melocoton"]), (QPalette.ColorRole.PlaceholderText, L["apagado"]),
                (QPalette.ColorRole.Mid, L["violeta"])]:
            pal.setColor(rol, QColor(color))
        app.setPalette(pal)
        app.setFont(fuente(16))
        app.setStyleSheet(ESTILO_LCARS.format(**L, fuente=FUENTE))


    ESTILO_LCARS = """
        QWidget {{ background: {fondo}; color: {melocoton}; font-family: {fuente}; font-size: 16px; }}
        QToolTip {{ background: {fondo}; color: {melocoton}; border: 2px solid {naranja}; padding: 4px; }}
        QLineEdit, QComboBox, QSpinBox {{
            background: {fondo}; color: {melocoton}; border: 2px solid {azul}; border-radius: 15px;
            padding: 3px 14px; min-height: 22px;
            selection-background-color: {lavanda}; selection-color: {fondo}; }}
        QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: {naranja}; }}
        QComboBox::drop-down {{ border: none; width: 26px; }}
        QComboBox::down-arrow {{ width: 10px; height: 10px; background: {azul}; border-radius: 5px; }}
        QComboBox QAbstractItemView {{ background: {fondo}; border: 2px solid {naranja};
            selection-background-color: {naranja}; selection-color: {fondo}; outline: 0; }}
        QSpinBox::up-button, QSpinBox::down-button {{ width: 0; border: none; }}
        QTableView {{ background: {fondo}; alternate-background-color: #0f0b06; border: none;
            gridline-color: {fondo}; selection-background-color: {lavanda};
            selection-color: {fondo}; outline: 0; }}
        QTableView::item {{ padding: 0 8px; }}
        QHeaderView {{ background: {fondo}; }}
        QHeaderView::section {{ background: {fondo}; color: {naranja}; border: none;
            border-bottom: 3px solid {naranja}; padding: 4px 8px; font-weight: bold; font-size: 17px; }}
        QHeaderView::up-arrow, QHeaderView::down-arrow {{ width: 10px; height: 8px; }}
        QScrollBar:vertical {{ background: {fondo}; width: 14px; margin: 0; }}
        QScrollBar:horizontal {{ background: {fondo}; height: 14px; margin: 0; }}
        QScrollBar::handle {{ background: {tostado}; border-radius: 7px; min-height: 30px; min-width: 30px; }}
        QScrollBar::handle:hover {{ background: {oro}; }}
        QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
        QScrollBar::add-page, QScrollBar::sub-page {{ background: #1a1209; border-radius: 7px; }}
        QPushButton {{ background: {naranja}; color: {fondo}; border: none; border-radius: 15px;
            padding: 5px 22px; font-weight: bold; font-size: 17px; min-height: 20px; }}
        QPushButton:hover {{ background: {melocoton}; }}
        QPushButton:pressed {{ background: {oro}; }}
        QPushButton:disabled {{ background: #3a2a14; }}
        QPushButton#peligro {{ background: {rojo}; }}
        QPushButton#peligro:disabled {{ background: #3a1a14; }}
        QMenu {{ background: {fondo}; border: 2px solid {naranja}; padding: 6px; }}
        QMenu::item {{ padding: 5px 22px; color: {melocoton}; border-radius: 12px; }}
        QMenu::item:selected {{ background: {naranja}; color: {fondo}; }}
        QMenu::item:disabled {{ color: #5a4630; }}
        QMenu::separator {{ height: 2px; background: {violeta}; margin: 5px 10px; }}
        QCheckBox {{ spacing: 10px; }}
        QCheckBox::indicator {{ width: 18px; height: 18px; border-radius: 9px;
            border: 2px solid {azul}; background: {fondo}; }}
        QCheckBox::indicator:checked {{ background: {azul}; }}
        QPlainTextEdit {{ background: {fondo}; color: {melocoton}; border: 2px solid {violeta};
            border-radius: 14px; padding: 8px; font-family: "DejaVu Sans Mono", monospace;
            font-size: 13px; }}
    """


    def ejecutar(cfg, intervalo=10, cable=True):
        app = QApplication(sys.argv)
        aplicar_estilo(app)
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


# ============================================================================
# Recursos incrustados
# Fuente Antonio (Vernon Adams), SIL Open Font License 1.1. Texto de la licencia:
#
# Copyright 2013 The Antonio Project Authors (https://github.com/googlefonts/antonioFont)
#
# This Font Software is licensed under the SIL Open Font License, Version 1.1.
# This license is copied below, and is also available with a FAQ at:
# http://scripts.sil.org/OFL
#
#
# -----------------------------------------------------------
# SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
# -----------------------------------------------------------
#
# PREAMBLE
# The goals of the Open Font License (OFL) are to stimulate worldwide
# development of collaborative font projects, to support the font creation
# efforts of academic and linguistic communities, and to provide a free and
# open framework in which fonts may be shared and improved in partnership
# with others.
#
# The OFL allows the licensed fonts to be used, studied, modified and
# redistributed freely as long as they are not sold by themselves. The
# fonts, including any derivative works, can be bundled, embedded,
# redistributed and/or sold with any software provided that any reserved
# names are not used by derivative works. The fonts and derivatives,
# however, cannot be released under any other type of license. The
# requirement for fonts to remain under this license does not apply
# to any document created using the fonts or their derivatives.
#
# DEFINITIONS
# "Font Software" refers to the set of files released by the Copyright
# Holder(s) under this license and clearly marked as such. This may
# include source files, build scripts and documentation.
#
# "Reserved Font Name" refers to any names specified as such after the
# copyright statement(s).
#
# "Original Version" refers to the collection of Font Software components as
# distributed by the Copyright Holder(s).
#
# "Modified Version" refers to any derivative made by adding to, deleting,
# or substituting -- in part or in whole -- any of the components of the
# Original Version, by changing formats or by porting the Font Software to a
# new environment.
#
# "Author" refers to any designer, engineer, programmer, technical
# writer or other person who contributed to the Font Software.
#
# PERMISSION & CONDITIONS
# Permission is hereby granted, free of charge, to any person obtaining
# a copy of the Font Software, to use, study, copy, merge, embed, modify,
# redistribute, and sell modified and unmodified copies of the Font
# Software, subject to the following conditions:
#
# 1) Neither the Font Software nor any of its individual components,
# in Original or Modified Versions, may be sold by itself.
#
# 2) Original or Modified Versions of the Font Software may be bundled,
# redistributed and/or sold with any software, provided that each copy
# contains the above copyright notice and this license. These can be
# included either as stand-alone text files, human-readable headers or
# in the appropriate machine-readable metadata fields within text or
# binary files as long as those fields can be easily viewed by the user.
#
# 3) No Modified Version of the Font Software may use the Reserved Font
# Name(s) unless explicit written permission is granted by the corresponding
# Copyright Holder. This restriction only applies to the primary font name as
# presented to the users.
#
# 4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
# Software shall not be used to promote, endorse or advertise any
# Modified Version, except to acknowledge the contribution(s) of the
# Copyright Holder(s) and the Author(s) or with their explicit written
# permission.
#
# 5) The Font Software, modified or unmodified, in part or in whole,
# must be distributed entirely under this license, and must not be
# distributed under any other license. The requirement for fonts to
# remain under this license does not apply to any document created
# using the Font Software.
#
# TERMINATION
# This license becomes null and void if any of the above conditions are
# not met.
#
# DISCLAIMER
# THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
# OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
# COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
# INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
# DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
# FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
# OTHER DEALINGS IN THE FONT SOFTWARE.
# ============================================================================

FUENTE_ANTONIO_400 = """
AAEAAAAQAQAABAAAR0RFRgeTB/IAAAEMAAAAWEdQT1PKmKNnAAABZAAAClRHU1VCsYKungAAC7gAAAHkT1MvMp3hTQMAAA2cAAAA
YFNUQVR5kmzdAAAN/AAAAC5jbWFwAGYiOgAADiwAAAJeZ2FzcAAAABAAABCMAAAACGdseWbzqGp/AAAQlAAAOrxoZWFkJ1x0BAAA
TSQAAAA2aGhlYRCjBVMAAE1cAAAAJGhtdHjv/lurAABNgAAAA6Rsb2NhXa5suAAAS1AAAAHUbWF4cAD2AKcAAFEkAAAAIG5hbWUl
OUbWAABRRAAAAdJwb3N0AAMAAAAAUxgAAAAgcHJlcGgGjIUAAFM4AAAABwABAAIADgAAAAAAAABCAAIACAAAAEYAAQBIAHgAAQDD
AMQAAQDGAMYAAQDIAMgAAQDXANcAAwDZANoAAwDdAN4AAwABAAEAAAAIAAEABQDXANkA2gDdAN4AAQAAAAoAKABOAAJERkxUAA5s
YXRuAA4ABAAAAAD//wADAAAAAQACAANrZXJuACBtYXJrABpta21rABQAAAABAAIAAAABAAEAAAABAAAAAwQYAEgACAAGABAAAQAK
AAAAAQP4A/gAAQPEAAwABQAkAB4AGAASAAwAAQE0BvYAAQFrB0wAAQCsB9sAAQEHB9sAAQGXBxoABAAAAAEACAABA7oDZAABA4YA
DAB8A1IDTANGA0ADOgNGAzQDLgMoAyIDIgMiAxwDHAMWAxADCgMEAxAC/gL4AvIC7ALmAuAC2gLmAtQCzgLIAsgCwgK8ArYCsAKq
AqQCngKqApgCkgKMAoYCgAKwAvgC/gJ6AnQCbgJoAmICbgJcAlYCUAL+AkoCRAI+AjgCMgIsAjgCJgIgAhoCFAIOAg4CCAICAfwB
9gHwAfwB6gHkAd4B2AHSAcwBxgHAAcwBugG0Aa4BqAGoAaIBnAGWAZABigGEAX4BigF4AXIBbAFmAWYBYAFaAVQBTgFIAUIBPAE2
ATABPAEqASQBHgEYARIBDAEGAQACDgD6Av4AAQGSBeYAAQHzBuAAAQFRBdwAAQGJBxoAAQGJB9sAAQGJBdwAAQF4BdwAAQJHBdwA
AQGDBdwAAQHhBxoAAQHhB4wAAQHhB9sAAQHhBdwAAQEUBuAAAQHrBdwAAQGSBdwAAQFpBdwAAQHVBdwAAQHWBdwAAQKnBdwAAQHJ
B0wAAQG4BdwAAQHJBxoAAQHJB4wAAQHJB9sAAQHJBdwAAQHkB0wAAQHkBdwAAQLLBdwAAQD8BvMAAQHABvMAAQESBdwAAQESByIA
AQD8BxoAAQD8B4wAAQD8B9sAAQD8BdwAAQD8ByIAAQD1BvMAAQHRBdwAAQGWBvMAAQG5BxoAAQG5B4wAAQG5B9sAAQG5BdwAAQKr
BvMAAQG3BdwAAQD6BvMAAQKwBdwAAQHDB0wAAQHDB98AAQHDBxoAAQHDB4wAAQHDB9sAAQHDBdwAAQFZBuAAAQGeCN8AAQGOBuAA
AQKeBuAAAQG6BuAAAQHdCB4AAQHdCJAAAQHdCN8AAQHdBuAAAQE7BuAAAQHQBuAAAQG/BuAAAQJfBuAAAQHYCFAAAQHCBuAAAQHY
CB4AAQHYCJAAAQHYCN8AAQHYBuAAAQH7CFAAAQH7BuAAAQKIBuAAAQECBuAAAQHvBuAAAQJqBuAAAQD4CB4AAQD4CJAAAQD4CN8A
AQD4BuAAAQHsBuAAAQHWBuAAAQGeBuAAAQGUCB4AAQGUCJAAAQGUCN8AAQGUBuAAAQG1BuAAAQHLBuAAAQJbBuAAAQG8CFAAAQG8
COMAAQG8CB4AAQG8CJAAAQG8CN8AAQG8BuAAAQIDBh0AAgAFAAAARgAAAEgAeABHAMMAxAB4AMYAxgB6AMgAyAB7AAUAAAAuAAAA
KAAAACIAAAAcAAAAFgABATQF3AABAWsF3AABAKwF3AABAQcF3AABAZcF3AABAAUA1wDZANoA3QDeAAIACAACBHwACgACAuAABAAA
A+oDSgAUABIAAAAAAAAAAAAAAAAAAP/sAAD/2AAAAAD/4gAAAAAAAAAA/+wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AP/i/+wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP/sAAAAAAAAAAAAAAAAAAAAAAAAAAD/4v/O/+L/xP+w/84AAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAP/sAAD/4gAAAAD/7AAAAAAAAAAAAAAAAP/sAAAAAP/s/84AAAAAAAAAAAAAAAAAAP+cAAD/xP+6AAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP+IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP+cAAAAAAAAAAAAAAAA
AAAAAAAA/9gAAAAAAAAAAAAAAAAAAP/sAAAAAAAAAAAAAP/YAAAAAP/i/8QAAAAAAAAAAAAAAAAAAP+IAAD/iP+cAAAAAAAAAAAA
AAAA/8QAAAAAAAAAAAAAAAAAAAAAAAD/QgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP+IAAAAAAAAAAAAAAAA/+wAAAAA
AAAAAP/Y/+z/xP9+AAD/zgAAAAAAAAAAAAAAAP/iAAAAAP/iAAAAAAAAAAAAAAAAAAAAAP/OAAD/zv/OAAAAAAAAAAD/7AAAAAAA
AP+c/5L/iAAA/8T/zgAA/9gAAAAAAAAAAAAAAAAAAAAA/8QAAAAAAAAAAAAAAAAAAP8QAAD/fv+SAAAAAP/sAAAAAP/i/9gAAAAA
AAAAAAAAAAAAAP9MAAD/av+SAAAAAP/2AAAAAP/2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP/sAAAAAP/sAAAAAAAAAAAA
AAAAAAAAAP/EAAAAAAAAAAAAAP/s/+wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgARAAEABwAAAAoADQAHABMAEwAL
ABsAHQAMACIAKAAPACoAKwAWAC8AOQAYADsAQQAjAEMARQAqAEgATQAtAF4AZwAzAGkAaQA9AHIAcwA+AHUAdwBAAJMAlABDAK0A
sgBFALcAtwBLAAIAGgABAAcABQAIAAgAEAAKAAsAAgAUABQAAgAbABsADwAiACkAAgAvAC8ADAAwADQAAwA1ADYABwA3ADcAEQA4
ADkACQA7AEIABABEAEYAAQBIAEwAAQBNAE0ABgBOAE4AAQBeAGUAAQBoAGgAAQBsAGwADgByAHMACAB1AHcACwB5AH0ABgCTAJQA
DQCtAK4ADQCvALIACgC3ALcACgACABYAAQAHAAMACgANAAEAEwATABAAGwAbAAgAHAAcABEAHQAdAAwAIgAoAAEAKgArAA8ALwAv
AA0AMAA0AAIANQA2AAUANwA3ABMAOAA5AAkAOwBBAAQATQBNABIAaQBpAAYAcgBzAAcAdQB3AAsAkwCUAA4ArQCuAA4ArwCyAAoA
twC3AAoAAQBMAAQAAAAhAWwBbAFsAWwBbAFsAWwBWgFUAU4BSAFCATwBPAE2ATYBNgEUAQIA6ADiANwAugCkAJ4BAgECAJgAmACY
AJgAmACSAAEAIQABAAIAAwAEAAUABgAHABYAHQAvAE0AWQByAHMAdQB2AHcAhwCTAJQAlQCcAJ4AoACiAK0ArgCvALAAsQCyALcA
yQABAIf/xAABAIT/pgABAIf/zgAFAJP/EACU/xAAoP9MAK3/EACu/xAACAAB/7oAAv+6AAP/ugAE/7oABf+6AAb/ugAH/7oAG/8k
AAEAWf+cAAEAhwAAAAYAEwAAAHL/ugBz/7oAgf+6AIf/ugCgAG4ABAATAAAAgf+6AIf/ugCgAG4ACACT/2AAlP9gAJUAAACg/7AA
ov/OAK3/YACu/2AAyf/YAAEAlP+cAAEAlP+mAAEAnP90AAEAlP+wAAEAFQAAAAEAnv+cAAQAkwAAAJQAAACtAAAArgAAAAEAnv+6
AAEAAAAKAEAAcgACREZMVAAmbGF0bgAOABwAAUNBVCAACgAA//8ABAAAAAEAAgADAAQAAAAA//8AAwAAAAEAAgAEY2NtcAAsZnJh
YwAmbGlnYQAgbG9jbAAaAAAAAQACAAAAAQAGAAAAAQAFAAAAAQAAAAcBIAESANAAsACQAFQAEAAEAAgAAQAIAAEANgABAAgABQAm
AB4AGAASAAwAfQACAFkAfAACAFAAeQACAE0AewADAE0AWQB6AAMATQBQAAEAAQBNAAQAAAABAAgAAQAsAAIAFgAKAAEABACQAAMA
oACEAAIADgAGAI4AAwCgAIIAjwADAKAAhAABAAIAgQCDAAQAAAABAAgAAQASAAEACAABAAQAHgACAJwAAQABAB0ABAAAAAEACAAB
ABIAAQAIAAEABABaAAIAnAABAAEAWQAGAAAAAQAIAAEACgACACYAEgABAAIAHQBZAAEABAAAAAIAnAABAFkAAQAAAAMAAQAEAAAA
AgCcAAEAHQABAAAABAABAAAAAQAIAAEAUgABAAYAAAABAAgAAgBEAEAAOAAiAAIAAAAQAAEABAAAAAEAAQABAAEAAAABAAEA1wAI
AAEAAAABAAEAAAAAAAEAAQABAFYAAQABAAIAAAABAAEAVgAEA18BkAAFAAAFMwTNAAAAmgUzBM0AAALNAAADhAAAAAAAAAAAAAAA
AIAAAGcAAABKAAAAAAAAAABuZXd0AMAAICIVCT3+4wAACT0CsSAAAJMAAAAABdwG4AAAACAAAwABAAEACAABAAAAFAABAAAAHAAC
d2dodAEAAAAAAgADAAAAAgEDAZAAAAK8AAAAAAAAAAIAAAADAAAAFAADAAEAAAAUAAQCSgAAADAAIAAEABAALwA5AH4A/wExAVMC
xgLaAtwDAQMEAwggFCAaIB4gIiAmIDogRCCsISIiEiIV//8AAAAgADAAOgCgATEBUgLGAtoC3AMAAwMDCCATIBggHCAiICYgOSBE
IKwhIiISIhX//wAAAFAAAAAA/yAAAP4e/gv+Cv3Z/dr9z+CRAAAAAOB74HHgfOBJ4Bffnd643sEAAQAwAAAATADUAAABkAAAAAAA
AAAAAAAAAAAAAYQBiAAAAAAAAAAAAAAAAAAAAAAAAACRAJgAtwCfAMYA1QC6ALgApwCoAJ4AyQCUAKIAkwCgAJUAlgDPAM0AzgCa
ALkAAQAJAAoADAAOABMAFAAVABYAGwAcAB0AHwAgACIAKgAsAC0ALgAvADAANQA2ADcAOAA6AKsAoQCsANMApgDiADsAQwBEAEYA
SABNAE4ATwBQAFYAWABZAFsAXABeAGYAaABpAGoAbABtAHIAcwB0AHUAeACpAMEAqgDRAJIAmQDEAMcAxQDIAMIAvADhAL0AfgCz
ANIAowC+AOcAwADQAIsAjADjANQAuwCcAOgAigB/ALQAjwCOAJAAmwAFAAIAAwAHAAQABgAIAAsAEgAPABAAEQAaABcAGAAZAA0A
IQAmACMAJAAoACUAywAnADQAMQAyADMAOQArAGsAPwA8AD0AQQA+AEAAQgBFAEwASQBKAEsAVQBSAFMAVABHAF0AYgBfAGAAZABh
AMwAYwBxAG4AbwBwAHYAZwB3ACkAZQCxALIArQCvALAArgAAAAEAAf//AA8AAgAyAAADWQbgAAcACwAAMwEzASMDIQMTIQMjMgEL
+QEjwzL+wS5FAQ6LAwbg+SABUP6wAfgDov//ADIAAANZCN8CJgABAAAABwDaARABBP//ADIAAANZCJACJgABAAAABwDbAHwBBP//
ADIAAANZCB4CJgABAAAABwDXACUBBP//ADIAAANZCN8CJgABAAAABwDZALUBBP//ADIAAANZCOMCJgABAAAABwDcAMIBBP//ADIA
AANZCFACJgABAAAABwDdAFEBBAACAEIAAARVBuAADwATAAAzASEVIREhFSERIRUhESEDEzMRB0IBYQKu/tIBHf7jATL9//71QV/t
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
AAIAV//sAv0G9gA9AEsAAAUiJj0BMxUUFjMyNjU0LgEvAS4BNTQ2Ny4BNTQ+ATMyFh0BIzU0JiMiDgEVFB4BHwEeAgcOAgceARUU
BgM+ATU0LgEnDgEVFB4BAaqTs8cwWj48GzQnxkBcT0xFVUyRZoupwlIvKDoeFkA/y0E/EQQFOkwkYj2wNyAqN25VJyoycRS0tF5c
YXhWRjxSPx+iNYFcSXwgPqRPWYRKuK9bVn5dJ0InJ0JKNqs2YlcoNks1FlOxQYilAr8WPCcwWlwzFkMmIUdhAAAAAAMAVADNBXYF
7wATACUARQAAJSIuAjU0PgIzMh4CFRQOAicyPgI1NC4BIyIOAhUUHgE3IiY1ETQ2MzIWHQEjNTQmIyIGFREUFjMyNj0BMxUUBgLl
jO+zY2Oz74yM77NjY7PvjIHCgUBz5ayBwYFBc+WjaGVVfGVnfS0gIDY2ICAtgVrNY7PvjIzvs2Njs++MjO+zY4Fal71jhPKZWpe9
Y4TymVpxWwHNYHhXe3ZrSh8dP/4fNBwcNJWOXmkABABeAM0FgAXvABQAHAAuAEIAAAERMzIWHQEUBgceARURIxE0LgEjERMzMjY1
NCYjEzI+AjU0LgEjIg4CFRQeARciLgI1ND4CMzIeAhUUDgICN9NtOxtHQxiADjAyATg0ESpTM4HCgUBz5ayBwYFBc+WsjO+zY2Oz
74yM77NjY7PvAa4DVGVsFD1NEAdRM/62AUwZJxb+XgIDQz1EK/yuWpe9Y4TymVqXvWOE8pmBY7PvjIzvs2Njs++MjO+zYwAAAgBn
AdsFhQbgAA4AFgAAAREzGwEzESMREwMjAxMRIREjNSEVIxEClc+sps+MDKqVsQz91Y8BrIUB2wUF++wEFPr7Ag0B8fwCA/7+D/3z
BId+fvt5AAAAAAIAaARaAysG9gAPAB8AAAEiLgE1ND4BMzIeARUUDgEnMj4BNTQuASMiDgEVFB4BAclYomdno1hYomdnolcyWjo6
XDIxWzo6XARaSpVvcJRKSpRwb5VKeS9fR0dfLy9fR0dfLwABAK//hAF0By0AAwAAFxEzEa/FfAep+FcAAAAAAgCQ/2sBVQbgAAMA
BwAAFxEzEQMRMxGQxcXFlQNH/LkENwM+/MIAAAIAP//rA1MG8wALADIAABM1MzUjNSEVIRUhFQMiLgE1ETQ+AjMyHgIdASM1NCYj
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
+mFnZ2FiZmZiNzc3NzU2NgZocUtKcXFKS3FISSssSEgsK0kAAAEAMgZoAqMHTAAaAAABIi4BIyIHDgEHJz4CMzIeATsBPgE3FwcO
AQH+LGBdKhAHEBUObxQ3QyYpZ10ZBA4aEHsJGkkGaCkpAgQdGjFEQxclJQIYLRwlZDwAAAAAAQAyBmgCNgb2AAMAABM1IRUyAgQG
aI6OAAAAAAEAMv2XAb0AAAATAAATIic1Mj4BNTQmJzczFx4BFRQOAac5PF9jJWI+KEUMaGNFfP2XEmIoQSVEUg3EkCuCRD1qQQAA
AQAyBjQCJwaoAAMAABM1IRUyAfUGNHR0AAAA//8AMgZoAvwHGgAGANcAAP//ADIGaAFjB9sABgDZAAD//wAyBmgBYwfbAAYA2gAA
//8AMgZoAk0HjAAGANsAAP//ADIGaAHCB98ABgDcAAD//wAyBmgCowdMAAYA3QAA//8AMgZoAjYG9gAGAN4AAP//ADL9lwG9AAAA
BgDfAAAAAAAAABwAKAA0AEAATABYAGQAigDKAQIBDgE0AUABWAFkAXABfAGIAZ4B2AHwAfwCCAIUAiACLAJMAmYCdgKCAqICvALI
Av4DCgMWAyIDLgNsA3gDqgPSA/wEOgR8BMgE2gT+BQoFFgUiBS4FSAVmBYIFmgWmBbwGBAYQBhwGKAY0BkAGTAbEBvwHOAdEB3wH
0ggUCCAILAg4CEQIZgiyCNQI4AjsCPgJBAkQCRwJKAlGCWAJbAl4CawJzgnaChYKIgouCjoKRgqKCpYLAAs4C3ILqgvGDAoMTAxu
DJAMnAyoDLQMwAzYDQANHA1EDVANXA1yDawN8A40DmAOjA7QDwQPQA9YD5YP3A/4EDAQfhCkEPoRSBFgEZoR3BHqEj4SdBLUEtQS
1BLgEvITBhMeEy4TQhNME4ITjBOYE7AT1hQKFBgUKBQ2FEQUUhRgFGwUkhS4FPQVMBVCFVQVZhWEFaAVvhXQFeIWBBYkFjoWThZk
FnIW3hc+F1oXxhgkGIQYsBjiGPAZBBlKGZQZ1hooGnIanBqyGsAa2hr2GwobHhs0G1AbehuMG6AbyhwyHEAcUhxeHGwcehyMHLIc
4BzuHRAdHh0mHS4dNh0+HUYdTh1WHV4AAQAAAAEAg15TFMVfDzz1CAMIAAAAAADccQ28AAAAANxxGlD/k/2XB9AI4wAAAAYAAgAA
AAAAAAABAAAJPf7jAAAIgv+T/QQH0AABAAAAAAAAAAAAAAAAAAAA6QQAAGYDiwAyA4sAMgOLADIDiwAyA4sAMgOLADIDiwAyBKYA
QgOVAJADlgB8A5YAfAO6AJADugAjAvMAkALzAJAC8wCGAvMALwLzAJAC6wCQA6sAfAPYAJAB7wCQAe8AfgHv/+oB7/+TAe8AIwNs
AFoDjQCQArcAkALzAJAFEACQA/YAkAP2AJADsAB8A7AAfAOwAHwDsABzA7AAfAOEAEsDsAB8BL4AfAN+AJADnwCiA7AAfAOrAJAD
PABPAnUAGAO6AIIDugCCA7oAggO6AHgDugCCA3MAKQU8ADYDHAAtAzsADwM7AA8CsgBFA4YAcQOGAHEDhgBxA4YAXgOGAHEDhgBx
A4YAcQVMAH4DrACVA24AfANuAHwDqwB8A8gAaANxAHwDcQB8A3EAfANxAFQDcQB8AosASQOhAHcDyQCRAfgAlQH4AJUB+ACCAfj/
7gH4/5cB+AAnAggAPgIIAD4DgACVAfcAkwJ5AJMFlgCPA8gAjwPIAI8DkgB8A5IAfAOSAHwDkgBkA5IAfANvAHwDkgB8BU4AfAOr
AJMDqwCTA6kAfAKCAJMDJABYA9UAkAJUACsDwgCHA8IAhwPCAIcDwgB8A8IAhwMGADEEjgA3Au8AHgMSAC8DEgAvAxIAJAKhAEgE
3gBHBtUARwbTAEcEZgBHBGQARwOfAMkDPQCSA1YAfANWAH0DVgCiA1YAbANWAFEDVgCPA1YAfANWAFQDVgBbA1YAZwJzAFoDTgDe
A2QAxQM9AEwGVABfBf8AXwYTAHcB7gAAAe4AAAIUAKsBzgB3AekAhAIxAL4EcQCrAhAAkgIQAJEDVgCfA1YAkgHgAJQDXQDFA2oA
SgNWACYC2gA2AuAASAK4AFgCuABaAvQAeASBADwC7AAwAjAAhgIwAFICkQBjApEATAJ0AJACdABFAeQAYQP4AKYEBgCfBDUArQJP
AJACTwCgBRgAUgUYAKwCXgBGAtcAmQLoAKEBnQBwBfIAfAO+AEUEKABiAyUAVwW6AFQF3gBeBgEAZwOTAGgCGQCvAeUAkAO+AD8D
bgB8BIcAfQMkAFgDVgBRAzsADwKoACgCfQA8AsYATAMkAF4C0gBUAtoAVwLaAEADVgCBBF0AbwOzAGEDlwBYA8IAhwiCAKYDPQBM
AAAAMgAAADIAAAAyAAAAMgAAADIAAAAyAAAAMgAAADIAAAAyAAAAMgMuADIBlQAyAZUAMgJ/ADIB9AAyAtUAMgJoADIB7wAyAAEA
AADpAFcABQBOAAQAAQAAAAAAAAAAAAAAAAADAAEAAAAJAHIAAwABBAkAAACuALIAAwABBAkAAQAOAKQAAwABBAkAAgAOAJYAAwAB
BAkAAwA0AGIAAwABBAkABAAeAEQAAwABBAkABQAaACoAAwABBAkABgAeAAwAAwABBAkBAAAMAAAAAwABBAkBAwAOAJYAVwBlAGkA
ZwBoAHQAQQBuAHQAbwBuAGkAbwAtAFIAZQBnAHUAbABhAHIAVgBlAHIAcwBpAG8AbgAgADEALgAwADAAMgBBAG4AdABvAG4AaQBv
ACAAUgBlAGcAdQBsAGEAcgAxAC4AMAAwADIAOwBuAGUAdwB0ADsAQQBuAHQAbwBuAGkAbwAtAFIAZQBnAHUAbABhAHIAUgBlAGcA
dQBsAGEAcgBBAG4AdABvAG4AaQBvAEMAbwBwAHkAcgBpAGcAaAB0ACAAMgAwADEAMwAgAFQAaABlACAAQQBuAHQAbwBuAGkAbwAg
AFAAcgBvAGoAZQBjAHQAIABBAHUAdABoAG8AcgBzACAAKABoAHQAdABwAHMAOgAvAC8AZwBpAHQAaAB1AGIALgBjAG8AbQAvAGcA
bwBvAGcAbABlAGYAbwBuAHQAcwAvAGEAbgB0AG8AbgBpAG8ARgBvAG4AdAApAAAAAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAALgB/4WwBI0A
"""

FUENTE_ANTONIO_700 = """
AAEAAAAQAQAABAAAR0RFRgeTB/IAAAEMAAAAWEdQT1O55rOwAAABZAAACkhHU1VCsYKungAAC6wAAAHkT1MvMp8NTTQAAA2QAAAA
YFNUQVR5lGtJAAAN8AAAACpjbWFwAGYiOgAADhwAAAJeZ2FzcAAAABAAABB8AAAACGdseWYvrcesAAAQhAAAO0xoZWFkJ6d0OAAA
TaQAAAA2aGhlYRDuBT4AAE3cAAAAJGhtdHgaHlRgAABOAAAAA6Rsb2NhbGp7ngAAS9AAAAHUbWF4cAD2AKcAAFGkAAAAIG5hbWUl
uEd+AABRxAAAAdpwb3N0AAMAAAAAU6AAAAAgcHJlcGgGjIUAAFPAAAAABwABAAIADgAAAAAAAABCAAIACAAAAEYAAQBIAHgAAQDD
AMQAAQDGAMYAAQDIAMgAAQDXANcAAwDZANoAAwDdAN4AAwABAAEAAAAIAAEABQDXANkA2gDdAN4AAQAAAAoAKABOAAJERkxUAA5s
YXRuAA4ABAAAAAD//wADAAAAAQACAANrZXJuACBtYXJrABpta21rABQAAAABAAIAAAABAAEAAAABAAAAAwQSAEgACAAGABAAAQAK
AAAAAQPyA/IAAQO+AAwABQAkAB4AGAASAAwAAQFIB1AAAQGBB2cAAQDHCAUAAQEECAUAAQGxB0oABAAAAAEACAABA7QDXgABA4AA
DAB8A0wDRgNAAzoDNANAAy4DKAMiAxwDFgMWAxADEAMKAwQC/gL4AwQC8gLsAuYC4ALaAtQCzgLaAsgCwgK8ArwCtgKwAqoC7AKk
Ap4CmAKkApICjAKGAoACegLsAnQCbgJoAmICXAJWAlACXAJKAkQCPgI4AjICLAImAiACGgIUAiACDgIIAgIB/AH2AfYB8AHqAeQB
3gHYAeQB0gHMAcYBwAG6AbQBrgGoAbQBogGcAZYBkAGQAYoBhAF+AiYCIAIaAhQCIAF4AggBcgFsAWYBYAFaAVQBTgFIAUIBPAE2
ATABPAEqASQBHgEYARIBDAEGAQAB9gD6AjgAAQGvBfIAAQIDBuAAAQFuBdwAAQGuB0oAAQGuCAUAAQGuBdwAAQGkBdwAAQJ1BdwA
AQGqBdwAAQH5B0oAAQH5B7kAAQH5CAUAAQH5BdwAAQEqBuAAAQIEBdwAAQGvBdwAAQFxBdwAAQHxBdwAAQH0BdwAAQHzBdwAAQLW
BdwAAQG4BdwAAQH+B2cAAQH+BdwAAQLwBdwAAQEKBu8AAQHhBu8AAQEqBdwAAQEqB0wAAQENB0oAAQENB7kAAQENCAUAAQENBdwA
AQENB0wAAQEPBu8AAQHvBdwAAQGQBu8AAQHZB0oAAQHZB7kAAQHZCAUAAQHZBdwAAQLZBu8AAQHVBdwAAQENBu8AAQLcBdwAAQHl
B2cAAQHlCCgAAQHlB0oAAQHlB7kAAQHlCAUAAQHlBdwAAQF2BuAAAQG3CQkAAQG3BuAAAQHBBuAAAQKoBuAAAQHRBuAAAQH7CE4A
AQH7CL0AAQH7CQkAAQH7BuAAAQFiBuAAAQG2BuAAAQHwBuAAAQHrBuAAAQHYBuAAAQJqBuAAAQH0CGsAAQHCBuAAAQH0CE4AAQH0
CL0AAQH0CQkAAQIXCGsAAQIXBuAAAQLFBuAAAQEoBuAAAQIJBuAAAQKrBuAAAQEQCE4AAQEQCL0AAQEQCQkAAQEQBuAAAQIIBuAA
AQH0BuAAAQGqBuAAAQGkCE4AAQGkCL0AAQGkCQkAAQGkBuAAAQHaBuAAAQHlBuAAAQHsBuAAAQJvBuAAAQHGCGsAAQHGCSwAAQHG
CE4AAQHGCL0AAQHGCQkAAQHGBuAAAQIUBh0AAgAFAAAARgAAAEgAeABHAMMAxAB4AMYAxgB6AMgAyAB7AAUAAAAuAAAAKAAAACIA
AAAcAAAAFgABAUgF3AABAYEF3AABAMcF3AABAQQF3AABAbEF3AABAAUA1wDZANoA3QDeAAIACAACBHwACgACAuAABAAAA+oDSgAU
ABIAAAAAAAAAAAAAAAAAAP/iAAD/zgAAAAD/zgAAAAAAAAAA/9gAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP/i/+IA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP/iAAAAAAAAAAAAAAAAAAAAAAAAAAD/4v/s/+L/2P+c/87/zgAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAP/sAAD/2AAAAAD/zgAAAAAAAAAAAAAAAP/iAAAAAP/i/+wAAAAAAAAAAAAAAAAAAP+mAAD/uv/EAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAP9qAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP+IAAAAAAAAAAAAAAAAAAAAAAAA
/9gAAAAAAAAAAAAAAAAAAP/YAAAAAAAAAAAAAP/OAAAAAP/Y/9gAAAAAAAAAAAAAAAAAAP+IAAD/nP+SAAAAAAAAAAAAAAAA/5wA
AAAAAAAAAAAAAAAAAAAAAAD/BgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP+mAAAAAAAAAAAAAAAA/+wAAAAAAAAAAP/E
/+z/pv9gAAD/4gAAAAAAAAAAAAAAAP/OAAAAAP/O/84AAAAAAAAAAAAAAAAAAP/OAAD/xP+6AAAAAAAAAAD/4gAAAAAAAP+w/5z/
kgAA/9j/xAAA/84AAAAAAAAAAAAAAAAAAAAA/+IAAAAAAAAAAAAAAAAAAP8aAAD/dP+wAAAAAP/sAAAAAP/i/+wAAAAAAAAAAAAA
AAAAAP8uAAD/fv+cAAAAAP/sAAAAAP/2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP/iAAAAAP/sAAAAAAAAAAAAAAAAAAAA
AP+6AAAAAAAAAAAAAP/Y/+IAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgARAAEABwAAAAoADQAHABMAEwALABsAHQAM
ACIAKAAPACoAKwAWAC8AOQAYADsAQQAjAEMARQAqAEgATQAtAF4AZwAzAGkAaQA9AHIAcwA+AHUAdwBAAJMAlABDAK0AsgBFALcA
twBLAAIAGgABAAcABQAIAAgAEAAKAAsAAgAUABQAAgAbABsADwAiACkAAgAvAC8ADAAwADQAAwA1ADYABwA3ADcAEQA4ADkACQA7
AEIABABEAEYAAQBIAEwAAQBNAE0ABgBOAE4AAQBeAGUAAQBoAGgAAQBsAGwADgByAHMACAB1AHcACwB5AH0ABgCTAJQADQCtAK4A
DQCvALIACgC3ALcACgACABYAAQAHAAMACgANAAEAEwATABAAGwAbAAgAHAAcABEAHQAdAAwAIgAoAAEAKgArAA8ALwAvAA0AMAA0
AAIANQA2AAUANwA3ABMAOAA5AAkAOwBBAAQATQBNABIAaQBpAAYAcgBzAAcAdQB3AAsAkwCUAA4ArQCuAA4ArwCyAAoAtwC3AAoA
AQBMAAQAAAAhAWYBZgFmAWYBZgFmAWYBVAFOAUgBQgE8ATYBNgEwATABMAEOAPwA4gDcANYAtACeANwA/AD8AJgAmACYAJgAmACS
AAEAIQABAAIAAwAEAAUABgAHABYAHQAvAE0AWQByAHMAdQB2AHcAhwCTAJQAlQCcAJ4AoACiAK0ArgCvALAAsQCyALcAyQABAIf/
nAABAIT/pgAFAJP/QgCU/0IAoP78AK3/QgCu/0IACAAB/7oAAv+6AAP/ugAE/7oABf+6AAb/ugAH/7oAG/9qAAEAWf+IAAEAh//E
AAYAEwAAAHL/nABz/5wAgf/OAIf/sACgAGQABAATAAAAgf/OAIf/sACgAGQACACT/zgAlP84AJX/2ACg/7AAov/EAK3/OACu/zgA
yf+cAAEAlP+mAAEAlP+IAAEAnP9+AAEAlP+6AAEAFQAAAAEAnv+IAAQAkwAAAJQAAACtAAAArgAAAAEAnv+6AAEAAAAKAEAAcgAC
REZMVAAmbGF0bgAOABwAAUNBVCAACgAA//8ABAAAAAEAAgADAAQAAAAA//8AAwAAAAEAAgAEY2NtcAAsZnJhYwAmbGlnYQAgbG9j
bAAaAAAAAQACAAAAAQAGAAAAAQAFAAAAAQAAAAcBIAESANAAsACQAFQAEAAEAAgAAQAIAAEANgABAAgABQAmAB4AGAASAAwAfQAC
AFkAfAACAFAAeQACAE0AewADAE0AWQB6AAMATQBQAAEAAQBNAAQAAAABAAgAAQAsAAIAFgAKAAEABACQAAMAoACEAAIADgAGAI4A
AwCgAIIAjwADAKAAhAABAAIAgQCDAAQAAAABAAgAAQASAAEACAABAAQAHgACAJwAAQABAB0ABAAAAAEACAABABIAAQAIAAEABABa
AAIAnAABAAEAWQAGAAAAAQAIAAEACgACACYAEgABAAIAHQBZAAEABAAAAAIAnAABAFkAAQAAAAMAAQAEAAAAAgCcAAEAHQABAAAA
BAABAAAAAQAIAAEAUgABAAYAAAABAAgAAgBEAEAAOAAiAAIAAAAQAAEABAAAAAEAAQABAAEAAAABAAEA1wAIAAEAAAABAAEAAAAA
AAEAAQABAFYAAQABAAIAAAABAAEAVgAEA5ACvAAFAAAFMwTNAAAAmgUzBM0AAALNAAADhAAAAAAAAAAAAAAAAIAAAGcAAABKAAAA
AAAAAABuZXd0AMAAICIVCT3+4wAACT0CsSAAAJMAAAAABdwG4AAAACAAAwABAAEACAABAAAAFAABAAAAHAACd2dodAEAAAAAAgAB
AAAAAAEFArwAAAAAAAAAAgAAAAMAAAAUAAMAAQAAABQABAJKAAAAMAAgAAQAEAAvADkAfgD/ATEBUwLGAtoC3AMBAwQDCCAUIBog
HiAiICYgOiBEIKwhIiISIhX//wAAACAAMAA6AKABMQFSAsYC2gLcAwADAwMIIBMgGCAcICIgJiA5IEQgrCEiIhIiFf//AAAAUAAA
AAD/IAAA/h7+C/4K/dn92v3P4JEAAAAA4HvgceB84EngF9+d3rjewQABADAAAABMANQAAAGQAAAAAAAAAAAAAAAAAAABhAGIAAAA
AAAAAAAAAAAAAAAAAAAAAJEAmAC3AJ8AxgDVALoAuACnAKgAngDJAJQAogCTAKAAlQCWAM8AzQDOAJoAuQABAAkACgAMAA4AEwAU
ABUAFgAbABwAHQAfACAAIgAqACwALQAuAC8AMAA1ADYANwA4ADoAqwChAKwA0wCmAOIAOwBDAEQARgBIAE0ATgBPAFAAVgBYAFkA
WwBcAF4AZgBoAGkAagBsAG0AcgBzAHQAdQB4AKkAwQCqANEAkgCZAMQAxwDFAMgAwgC8AOEAvQB+ALMA0gCjAL4A5wDAANAAiwCM
AOMA1AC7AJwA6ACKAH8AtACPAI4AkACbAAUAAgADAAcABAAGAAgACwASAA8AEAARABoAFwAYABkADQAhACYAIwAkACgAJQDLACcA
NAAxADIAMwA5ACsAawA/ADwAPQBBAD4AQABCAEUATABJAEoASwBVAFIAUwBUAEcAXQBiAF8AYABkAGEAzABjAHEAbgBvAHAAdgBn
AHcAKQBlALEAsgCtAK8AsACuAAAAAQAB//8ADwACABwAAAOEBuAABwALAAAzEyEBIwMhAxMzAyMc+wFiAQv6Kv7kJkDmdgQG4Pkg
ATr+xgIRA3QA//8AHAAAA4QJCQImAAEAAAAHANoA/wEE//8AHAAAA4QIvQImAAEAAAAHANsAQAEE//8AHAAAA4QITgImAAEAAAAH
ANcAFQEE//8AHAAAA4QJCQImAAEAAAAHANkAwgEE//8AHAAAA4QJLAImAAEAAAAHANwAqwEE//8AHAAAA4QIawImAAEAAAAHAN0A
RQEEAAIANAAABIwG4AAPABMAADMBIRUhESEVIREhFSERIwMTMxEHNAE6AxL+6gEG/voBIv3S8DZU0iMG4Of+AOj91ucBOv7GAgAD
+gEAAAADAIQAAAONBuAAEwAeACsAADMRITIeAR0BFAYHHgIdAQ4CIyczMj4BPQE0JisBNTMyPgI9ATQuASsBhAF9hZ5HR1NFUyQB
UKqJeV81PxwxTXFjIywYCRo1KloG4FGvjjaJsSMXd6tmLbDdZtAvbl+OgHXJFDFYRGpHShoAAQBu/+wDawb0ACYAAAUiLgE1ETQ+
AjMyHgIdASE1NCYjIgYVERQeATMyNj0BIRUUDgEB7YCqVShalm5kjVkp/v0sQkkxFTItRDABB06pFHbjoQL/ecKKSkF6rWzy4YJ7
hXf8ylx1N4CL/Pmn324A//8Abv2CA2sG9AImAAoAAAAHAN8BGwAAAAIAhAAAA4EG4AALABYAADMRITIeARUTFA4BIyczMj4BNQM0
JisBhAGLhqJJAUuminZYLz8fAUJTTwbga8qP/Oat5XDQJmFZA2WHdv//AAgAAAOBBuACJgAMAAAABwDg/9b9BAABAIQAAALeBuAA
CwAAMxEhFSERIRUhESEVhAJO/r4BMv7OAU4G4Of+AOL90OcAAP//AIQAAALeCQkCJgAOAAAABwDaAN0BBP//AFAAAAL3CL0CJgAO
AAAABwDbAB4BBP//ACUAAAMjCE4CJgAOAAAABwDX//MBBP//AIQAAALeCQkCJgAOAAAABwDZAKABBAABAIQAAALgBuAACQAAMxEh
FSERIRUhEYQCXP6wATj+yAbg6f4s6vzHAAAAAAEAbv/uA3AG9AAnAAAFIiYZATQ+AjMyHgIdASM1NCYjIgYVERQWMzI2PQEjNSER
IycOAQHPn8ItX5hrdJJPHvoxREs6MU5MP4cBcXgpFo8S+wEaAv12uoFDRYO+eH24d2R1lf0Fpo+TrO3D/D+tW2QAAAAAAQCEAAAD
jAbgAAsAADMRIREzESERIREjEYQBDPABDP708Abg/TgCyPkgAzL8zgAAAQCKAAABlgbgAAMAADMRIRGKAQwG4PkgAAAA//8AewAA
AeIJCQImABYAAAAHANoASQEE////vAAAAmMIvQImABYAAAAHANv/igEE////kQAAAo8ITgImABYAAAAHANf/XwEE//8APgAAAaUJ
CQImABYAAAAHANkADAEEAAEAU//sAykG4AATAAAFIiY1ESERFB4BMzI+ATURIREUBgHBrcEBAw0qLCwqDgEMvxTPygE6/tM0WDQz
XUAFPvrP2eoAAQCEAAADyAbgAAoAADMRIREBIQkBIQERhAEMAQwBFf7cATv+5f7lBuD81gMq/Jz8hAM2/MoAAAABAIQAAALjBuAA
BQAAMxEhESEVhAEMAVMG4PoE5AAA//8AhAAAAxoG4AAmAB0AAAAHAJwBrwAAAAEAhAAABQUG4AAOAAAzESEbASERIxETAyMDExGE
AU366wFP7wrt1fcKBuD6+gUG+SACkAJa+x4E4v2m/XAAAAABAIQAAAOpBuAACwAAMxEzAQMRMxEjARMRhNIBdRPxvv6BDwbg++AB
4AJA+SAERf4y/Yn//wCEAAADqQhrAiYAIAAAAAcA3QCWAQQAAgBu/+wDeAb1ABIAIgAABSIuATURND4BMzIeAhURFA4BJzI+ATUR
NCYjIgYVERQeAQH2ia1SUK6NapJaKU+qiTIyEStHSTQRNRR05KgDJZjYdEJ9s3L826jkdOg8e14DNHN9eXb8y2B7OgD//wBu/+wD
eAkJAiYAIgAAAAcA2gEtAQT//wBu/+wDeAi9AiYAIgAAAAcA2wBuAQT//wBu/+wDeAhOAiYAIgAAAAcA1wBDAQT//wBu/+wDeAkJ
AiYAIgAAAAcA2QDwAQQAAwBe/zIDoQdyAAMAFgAmAAAXJwEXASIuATURND4BMzIeAhURFA4BJzI+ATURNCYjIgYVERQeAcFjAthr
/lWJrVJQro1qklopT6qJMjIRK0dJNBE1zigIGCT4nnTkqAMlmNh0Qn2zcvzbqOR06Dx7XgM0c315dvzLYHs6//8Abv/sA3gIawIm
ACIAAAAHAN0AcwEEAAIAbgAABIEG4AATAB4AACEiLgE1ETQ+ATMhFSERMxUjESEVJTMRIyIGFREUHgEB8YirUE6rjQKB/vf5+QEV
/XBvbEgyEDNr26gDIZjPauf+AOj91ufpBQtmdfzSYHEwAAIAhAAAA34G4AAOABkAADMRITIeAh0BFA4BKwEZATMyPgE9AS4BKwGE
AZRpi1AiO5iKkVw7OhMBMFVeBuBAfrl5JarvfP1KA5M8i3Qij5MAAgCSAAADjgbgABAAGwAAMxEhETMyHgIXFRQOASsBGQEzMj4B
PQE0JisBkgEMiGqKUCMBPJmKkVw7OhMvV14G4P75RIXAexyq9YL+aAJ2Qo90GJWiAAAAAAMAbv7cA3gG9QADABYAJgAACQE3EyUi
LgE1ETQ+ATMyHgIVERQOAScyPgE1ETQmIyIGFREUHgECzP74quL+pomtUlCujWqSWilPqokyMhErR0k0ETX+3AEfXP74nXTkqAMl
mNh0Qn2zcvzbqOR06Dx7XgM0c315dvzLYHs6AAAAAgCEAAADiQbgACEALQAAMxEhMh4BFRQGBx4DFRwBHgIXIS4DNDU0LgEvARET
MzI+AT0BNC4BKwGEAbuKiCs/YS4+JhEBAgQD/vQDAwMBFz05VgFrMTMTEjk8WwbgbNCWm7EeCDtxsYAKXH18WAgFXZCmoT5PUSAD
BfzBBA8sdm8LXWQmAAAAAAEASf/sAzMG9QA2AAAFIi4CPQEzFRQWMzI+ATU0Ji8BLgI1ND4BMzIeAh0BIzU0LgEjIg4BFRQeAR8B
HgEVFA4BAcVuk1Uk/jBHMDERU1SCNlczRKKNaolNIPcRLiwqNBccOiuRaHREoBRFhb96nbGOfC1jUGOkWIY4fptgi8BjQX2zc21+
UGo1JU09N1BKLp1w8pWe124AAQASAAACsQbgAAcAADMRIzUhFSMR4M4Cn8YF+Ojo+ggAAAAAAQB3/+wDfwbgABUAAAUiLgE1ESER
FB4BMzI+ATURIREUDgEB/ImsUAEMDTI5OTMMAQxPqxRn0aAFHPrpSnA+PXBLBRf65KDRZwAA//8Ad//sA38JCQImADAAAAAHANoB
NAEE//8Ad//sA38IvQImADAAAAAHANsAdQEE//8Ad//sA38ITgImADAAAAAHANcASgEE//8Ad//sA38JCQImADAAAAAHANkA9wEE
AAEAJgAAA30G4AAJAAAhATMbATMbATMDATf+7/9zRwc9YPr7BuD85f3QAjADG/kgAAEALgAABSMG4AAMAAAhAzMbATMbATMDIQsB
AQXX8IGk2KVy8cr+9ZyiBuD7GgTm+xoE5vkgBJL7bgAAAAEAKQAAA1gG4AALAAAzCQEzGwEzCQEjCwEpAQ/+8uKvjfv+9gEf6LOR
A7ADMP31Agv8e/ylAh394wAAAAEAEQAAA10G4AAJAAAhEQEhEzMTMwERATj+2QEArgSb//7nAr8EIf1uApL73/1B//8AEQAAA10J
CQImADgAAAAHANoA8AEEAAEAPwAAAsUG4AAJAAAzNQEhNSEVASEVPwFt/rQCZf6TAWXuBQvn2frg5wAAAgBl//EDWAXuACUAMgAA
BSImJzU0PgI3NTQuASMiDgEdASE1ND4CMzIeAhURITUOAjcyNjcRDgMdARQWAXiadwJFgLJtDCosKy0Q/vojVJFuYYpWKP71DDpX
JDI8BzxSMhYrD+C5YHiWXkYog0xbKitZRUMtZ6JxOzdtpG37x5UrSy7MSCUCBBsvOEw3qGddAAAA//8AZf/xA1gIBQImADsAAAAH
ANoBHgAA//8AZf/xA1gHuQImADsAAAAHANsAXwAA//8AZf/xA2QHSgImADsAAAAGANc0AAAA//8AZf/xA1gIBQImADsAAAAHANkA
4QAA//8AZf/xA1gIKAImADsAAAAHANwAygAA//8AZf/xA1gHZwImADsAAAAGAN1kAAAAAAMAa//uBToF7gA+AEsAVgAABSImJw4C
IyImPQE+Azc1NC4BIyIOAR0BITU0PgIzMhYXPgEzMh4CFREhFRQeATMyPgEvASEVFA4CJTI2NxEOAx0BFBYBMzU0LgEjIg4BFQPZ
ZIcgF1RuP6SnAkZ/sW0NKi0pLRH++yNTkW5VbyEmeVhpjFEj/iISMC0zLAoBAQEHGkmL/Y8yPAc9UzEVKwG41g4qKzUxDRJRQSVB
Kd/GZHSQXEYpXEhuPShWRUktZ6JxOzc2NThAeqts/rn+XHs9S3tGaUZ2v4dJ10glAfEbLjZMOJdnXQLFrUtnNEBxSwAAAAACAIf/
8QN4Bu8AEwAjAAAFIiYnFSERIRE+ATc2HgEVERQOAScyNjURNC4BIyIOARURFBYCYENtIP73AQkXbjd3gjMyesVFIg0qLik2GisP
SVKMBu/+gTtCAQJzzIT9hX/MdtSFgQJmRGg7KGRa/ZZ8hwAAAAEAbv/uA08F7gAqAAAFIi4CNRE0PgEzMh4CHQEhNTQuASMiDgEV
ERQeATMyPgE9ASEVFA4CAe5zllUiPqeeYYZSJf8ADCouLTITES8uLS0OAQAkUogSR4bAeQHmpu6APHGgZKWuQV0xMl9C/VxEYDM1
YEGymGepeEEAAP//AG79ggNPBe4CJgBEAAAABwDfAQsAAAACAG7/8QNiBu8AEwAjAAAFIi4BNRE0PgEzMhYXESERITUOATcyPgE1
ETQmIyIGFREUHgEBgnp2JDqDbEBmHAEJ/vcebBUwMxMrR0QrEy4Pg+CLAmN5wXI9MgFw+RGLTE7TOXdbAlhugn90/ZdNbzsAAgBf
/+sDuAb1ACkAOQAABSIuAT0BND4BFx4BFzQuAycHJzcuASc3HgEXNxcHHgQVERQOAScyNjURLgEjIg4BHQEUHgEB65etSEWYfTpP
GwUIDREL0UG9KmkyiU6ROsdCsxMiGxQKPKmlSjQGRjkuNBUXNxVy4aVnr+VvAwEdGg0+UlVJFXSJajA8EZcMTERuiWIjeJOaiTL+
trD1f+l0gAFAKTg0cl6zVWEoAAIAbv/uA1YF7gAhACwAAAUiLgI1ETQ+AjMyHgIVESERFBYzMj4BPQEhFRQOAgMzNTQuASMiDgEV
AeFxkVEgK1uSZ2mMUSP+IyJMMysJAQYdT5Le1g4qKzUxDRJIiL92Ai9pqnhBQHqrbP6//tlthD5tRoRQebyCRAOJwEtnND5rRAAA
//8Abv/uA1YIBQImAEgAAAAHANoBEgAA//8Abv/uA1YHuQImAEgAAAAGANtTAAAA//8AWv/uA1gHSgImAEgAAAAGANcoAAAA//8A
bv/uA1YIBQImAEgAAAAHANkA1QAAAAEAQgAAAlcG+AAWAAAzESM1MzU0NjMyFhcVJiMiBh0BMxUjEbZ0dYJ5PlsMHR8zKZiYBOK/
Tn6LEwWnBCosRr/7HgAAAgBk/x0DYQXvACEAMQAABQYmJzceATc+AT0BDgEjIi4BNRE0PgEXMhYXNSERFA4CAzI+ATURNCYjIg4B
FREUFgHVfK5HXTV9SUxQGmtMankyNH5uTWUUAQkoXJhVJC4WMD8wLg4q4QIzOqciKwEBaFd3SzhwwnsB44PNdgFOSYX63VmVbT0C
QStpXgHrY3Y4YT/+Em+BAAABAIcAAAOBBu8AFAAAMxEhET4BMzIWFREhETQmIyIOARURhwEJFHlcg4X++DczKTkdBu/+QU1xraT7
YwSESEkuVDj7pQAAAP//AIcAAAGSB0wCJgBRAAAABgDYVQAAAAABAIgAAAGRBdwAAwAAMxEhEYgBCQXc+iQAAAD//wB4AAAB3wgF
AiYAUQAAAAYA2kYAAAD///+5AAACYAe5AiYAUQAAAAYA24cAAAD///+OAAACjAdKAiYAUQAAAAcA1/9cAAD//wA7AAABoggFAiYA
UQAAAAYA2QkAAAD//wA8/zsBsQdMAiYAVwAAAAYA2HIAAAAAAQA8/zsBsQXcABAAABciJic1HgEzMjY1ESERFA4B3ThQGQsVDSQb
AQk0X8UKB7kCAigcBZf6c156PAAAAQCHAAADrgbvAAoAADMRIREBIQkBIQERhwEJAQABDf7fATL+8v7wBu/8QwKq/R79BgLJ/TcA
AAABAIQAAAGMBu8AAwAAMxEhEYQBCAbv+REAAAD//wCEAAAC6AbvACYAWQAAAAcAnAF9/9UAAQCDAAAFZQXuACIAADMRIRU+ATMy
Fhc+ATMyFhURIRE0JiMiBhURIRE0JiMiBhURgwEJFnVlTXIfJnxdknr++DYvPEP+9y01RT0F3KNQZURTRlHErfuDBIBQRVNQ+44E
gkNQaUj7nAABAIMAAAOBBe4AFAAAMxEhFT4BMzIWFREhETQmIyIOARURgwEJFIBdgoL+9zszKTkcBdysTXGtpPtjBI1BSi1PNfuZ
//8AgwAAA4EHZwImAFwAAAAGAN19AAAAAAIAbv/uA1wF7gAUACYAAAUiLgI1ETQ+ATMyHgIVERQOAicyPgE1ETQuASMiDgEVERQe
AQHmbJJVJUmmiWiPVygjVZBuLS4QEi4rLS8RES8SQ3+3dQIxjdl7RoGwav3Pc7aBRNY3YkACn0RiNjZiRP1hQGI3AAAA//8Abv/u
A1wIBQImAF4AAAAHANoBHgAA//8Abv/uA1wHuQImAF4AAAAHANsAXwAA//8AZv/uA2QHSgImAF4AAAAGANc0AAAA//8Abv/uA1wI
BQImAF4AAAAHANkA4QAAAAMAbv9TA1wGiAADABgAKgAABScBFwEiLgI1ETQ+ATMyHgIVERQOAicyPgE1ETQuASMiDgEVERQeAQEc
ZAH9Zf7MbJJVJUmmiWiPVygjVZBuLS4QEi4rLS8RES+tHAcZHPmCQ3+3dQIxjdl7RoGwav3Pc7aBRNY3YkACn0RiNjZiRP1hQGI3
AP//AG7/7gNcB2cCJgBeAAAABgDdZAAAAAADAG7/7gVCBe4ALQA/AEoAAAUiLgI1ETQ+AjMyFhc+ATMyHgIVESERFBYzMj4BPQEh
FRQOAiMiJicOAScyPgE1ETQuASMiDgEVERQeAQEzNTQuASMiDgEVAexsk1gnKluSZ055Lix6UmmMUSP+IiNMMysJAQceT5J1T3Qp
LHlQLDASEzArLTATEjABp9UOKis1MA0SQ4G3dQIvarCBRjkzMzlAeqts/rn+322ES3tGaUZ5v4ZHNzAwN9Y3YkACn0RiNjZiRP1h
QGI3AsatS2c0RHJEAAIAhP7jA3gF6wATACMAABMRIRU+ATMyHgEVERQOASMiJicREzI2NRE0LgEjIg4BFREUFoQBCR18P3N2KiiB
hD1kHXVDKA0sMCU1HSz+4wb5h0pMe9SE/d2Q7ItCK/6IAeKDegJuQWk+JmRd/YZzfwACAIX+4wN1Bu8AEwAjAAATESERPgEzMh4B
FREUDgEjIiYnERMyNjURNC4BIyIOARURFBaFAQodeT9zdSkngIQ9YR10QyYMLC8lNRwr/uMIDP5mSkx71IT93ZDsi0Ir/ogB44N6
AmpBaT4mZF39inN/AAAAAAIAbv7jA14F6wATACIAAAERDgEjIi4BNRE0PgEzMhYXNSERATI+ATURNCYjIgYVERQWAlUUaD58gi8x
eW0/dB0BCf6AKjUYMkJEJSD+4wGDMUeC4o8CN4TTfD1EcvkHAeErZlgCenp2gXT9kmeJAAABAIQAAAKRBe4AEAAAMxEhFT4BMzIW
HAExIg4BBxGEAQsagWQCAS5rVxIF3KdXYkRYRBYtJftaAAEAUP/tAx8F7gAuAAAFIiY9ATMVFBYzMjY1NC4BLwEuATU0NjMyHgEd
ASM1NCYjIgYHBh4BHwEeARUUBgG6tbD5MDY0Mh09MIddXLOwcpZK7S02NTICARYvJo5wa6wTzupheWJmRlYyXlsrelTDdr+xVb6g
UmNjZjtKKE1JI4Fl3IC9wwAAAAABAIcAAAO8BvUALwAAMxE0PgIzMh4BHQEUDgEHHgIdARQOAisBNTI+ATURNCYjNTI2NRE0JiMi
BhURhyZXkWqEqlMeRjtVXyceTo5xaFBaJFRxUDk1QTo7BYlbiVstRZ+IxU1tRhMUYqByTXCxe0DUHVBKAQVkTMhERgEMRTc3Rfpi
AAABACz/9gJGBuAAFAAABSIuATURIzUzESERMxUjERQeATMVAZJgZiZ6egEJkpIWQUAKMWpUBBjAASP+3cD8FiMkDMoAAAEAev/t
A3MF3AAUAAAFIi4BNREhERQWMzI2NRMhESE1DgEBhVl3OwEKKkNGMwEBCP73HGoTUJ94BIj7oVZgbUcEYfoknExj//8Aev/tA3MI
BQImAG0AAAAHANoBMgAA//8Aev/tA3MHuQImAG0AAAAHANsAcwAA//8Aev/tA3gHSgImAG0AAAAGANdIAAAA//8Aev/tA3MIBQIm
AG0AAAAHANkA9QAAAAEALwAAAyYF3AAJAAAhAzMbATMbATMDAQjZ+mEhFBxT+NkF3Pzi/pkBaAMd+iQAAAEAMQAABLoF3AAUAAAz
AzMbATMbATsCGwEzGwEzAyMLAfrJ30wiBiFZS2g5YioGHUPevuiYogXc/Yf+vgFDAnj9lP6xAU4CbfokBGf7mQAAAQAbAAADLgXc
AAsAADMBAzMbATMDASMLARsBC/rrmoTq/gEN9p2LAw8Czf5PAbH9F/0NAcH+PwABACv+9wM8BdwAFQAAEzUzMjY3NiYnAzMbATMb
ATMBDgIjWVcsPAQHBATw/GAoFiRY+/78CydORf73tw8ZDUMeBZj9Af5sAZQC//nkR1kp//8AK/73AzwIBQImAHUAAAAHANoA5wAA
//8AK/73AzwHSgImAHUAAAAGANf9AAAAAAEASQAAAqAF3AAJAAAzNQEhNSEVASEVSQFK/s8CPv64ATrIBDHjv/vB3gAAAQA5AAAE
ywb4ACkAADMRIzUzNTQ2MzIWFxUmIyIGHQEhNTQ2MzIWFxUmIyIGHQEzFSMRIREhEa10dYJ5PlsMHR8zKQF1gnk+WwwdHzMpmJj+
9/6MBOK/Tn6LEwWnBCosRk5+ixMFpwQqLEa/+x4E4vseAAACADkAAAaLBywAKwAvAAAzESM1MzU0NjMyFhcVJiMiBh0BITU0NjMy
FhcVJiMiBh0BIREhESERIREhEQE1IRWtdHWCeT5bDB0fMykBdYJ5PlsMHR8zKQJY/vf+sf73/owDzAEJBR2/R36LFAWmBCosP0d+
ixQFpgQqLD/6JAUd+uMFHfrjBkfBwQAAAAEAOQAABokHBgAwAAAzESM1MzU0NjMyFhcVJiMiBh0BITU0PgEzMh4CFxEhES4BIyIO
AR0BMxUjESERIRGtdHWCeT5bDB0fMykBdSOHlS9yhp1b/vhDZSRFNgeYmP73/owE4r9OfosTBacEKixGTlV9RQcPFxD5NwY5Dw4m
MxZGv/seBOL7HgACADkAAAQOBycAGAAcAAAzESM1MzU0NjMyFhcVJiMiBh0BIREhESERATUhFa10dYJ5PlsMHR8zKQJY/vf+sQFP
AQkFHb9CfosUBaYEKiw6+iQFHfrjBkfBwQAAAAEAOQAABAwHBgAdAAAzESM1MzU0PgEzMh4CFxEhES4BIyIOAR0BMxUjEa10dSOH
lS9yhp1b/vhDZSRFNQiYmATiv05VfUUHDxcQ+TcGOQ8OJjMWRr/7HgACAKYCLgL/BvQAIgAuAAABIiYnNTQ+Ajc1NC4BIyIGHQEj
NTQ+AjMyHgEVESM1DgE3MjY3EQ4CHQEUFgGCemACNmaPWAQhKzEh0BxCdFhofTnUClwGKC8GQUsfIwIusZNPYHlLOSEqPmY9SVM6
JFKBWi9Sn3T8q24nU6g6HQGNHDFFPHlSSwAAAgCfAisC/gb0ABEAHwAAASIuATURND4BMzIeARURFA4BJxY2NRE0JiMiBhURFBYB
0HOGODmGcnaDNTaEdC8oIzQ2IygCK16xfAG+cK1jYq1x/kJ5smCqAV1SAhdRXl5R/elPXgAAAAACAGf/6wODBvUAEgAmAAAFIi4B
NRE0PgEzMh4BFREUDgInMj4CNRE0LgEjIg4BFREUHgIB9ZCvT1GwjY2vUixemG0dMCMTJDwjIjslESIwFXbenANJmM9qas+Y/Ld1
uIBD5xM2Z1QDWWJfHhxeZPymVWc2EgAAAAABACgAAAIOBuAADAAAIREOAiM1PgI3MxEBAhhKUyU1a1oc0AWUHCcTxwg1XEL5IAAB
AI0AAANWBvQAKQAAMzU0PgE3Ez4DNTQuASMiDgEdASE1NBI2MzIeARUUDgEHAw4CByEVoClUP64SHRQLFyseHjEc/wAznqF9lkQd
MiCiID81EgGWaGC4vmkBIR5BTmNAYWoqJW9x32y+ARCRhN2GUpB/OP7gOniETNIAAQBp/+wDYwb0ADMAAAUiJj0BMxUUHgEzMj4B
NTQuASsBNTMyPgE1NC4BIyIOAR0BITU0NjMyFhUUBgceAhUQAgHVzZ/7EDQ2NTYTGkZCTEpARx0cNiYtNBX+/abNyLpWX0ZQIrUU
9flzellyNkGDYnOPQsw5fWZeZCcvZ1U1N+zk6OiLySMgfK1t/v/+9gAAAgBaAAADgwbgAAoADQAAIREhNQEhETMVIxEBMxECDP5O
AYMBHoiI/i7jATbFBOX7Ltj+ygIOA2UAAAAAAQB6/+wDPwbgACYAAAUiLgE9ATMVFBYzMjY1ETQmIyIGFScRIRUhET4BMzIWEh0B
FA4CAdd8mkf7IkA5KyQ+MjbsAov+bBNkOmp3MRZHkBRZo2/dwUVdVlcBwlZpVFcUA3jw/psmLXz/AMYkpvahTwAAAAACAGb/6wNx
BvUAJQA3AAAFIi4CNRE0PgEzMh4BFxUjNTQuASMiDgEdAT4BNzYeAR0BFA4BJzI+AT0BNC4BIyIOAQcRFB4BAfN6nFYhWLGHdZdK
AfoMLTEzMxEdakB4iDhBpZgwNhUVNC0mOSMEFzkVS47LgALTyehiVsOkWyRjdTM1eWj7KCsBAnXqrmGl4XLpKGFVp2J2NhsqGf7C
VW01AAAAAAEAaAAAA3EG4AASAAAzNhoBNz4BNyE1IRUGAgcGCgEH0BJbdjorPwX+DAMJCXA4LlQ9DfIBqQF0pIaqE+rCUP77s47+
tf6OywAAAAADAF//6wNZBvUAGwAqADoAAAUiJj0BND4BNy4BNTQ2MzIWFRQGBx4CHQEUBicyPgE9ATQmIyIGHQEUFhMyPgE1NC4B
IyIOARUUHgEB38DAIkEvSkOzyMytQUstPyG5wDIvDTU5NkEqSyMxGxYwKScxFhkyFd/lflmgeyA1yH/m0s3rgcc0IHygWHno4eUx
aFGQg4uJhpN5bQM5L3tycW0iJ25tcnouAAACAEP/7AM3BvUAJgA3AAAFIi4BPQEzFRQeATMyPgE9AQ4BIyIuAT0BND4CMzIeAhUR
FA4BAzI+ATcRNCYjIg4BHQEUHgEBuW6bUv0RMS8yKAcZUTl7jz0hU5Z1epVMGk6phCIrGwksQzAyExMyFFXDo2AlanYwPYBjyxAV
eeinQHzFi0lIi82E/UHJ8WwDiAoQCgGAe3k3blKdXnI0AAAAAQBMAjQBvAbgAAsAABMRDgEjNT4CNzMR7iBYKidfSwqVAjQDxBgZ
ggMoQir7VAAAAQC2AjUCswb0ACcAABM1ND4ENz4BNTQuASMiDgEdASMnND4BMzIeAhUUDgMHIRW5HTA7PTcTGh0SIBYWIRO2ASVy
ckJdOhswTFVKFQEjAjU+K2t2dmpTGCl9P0JIHBxLRppKhbdgNFt3RGCdiIGIUJcAAAABAJ4CWgLLBvIALwAAASImPQEzFRQWMzI2
NTQmKwE1Mz4CNTQuASMiDgEdASMnPgEzMhYVFAYHHgEVFAYBqJF5uiA4OR4xSx0aLzcZFSYaHyQPvAEBfJKPhzVDSjGIAlqio05P
W09eYGlqjAIgS0I9QhofRDkcIZyUmJhbfxcflWyprgABADkAAALqBucAAwAAMwEzATkB1dz+Kgbn+RkAAwBaAAAF/QbnAAMADwA0
AAAhATMJAREOASM1PgI3MxEBNTQ2NxM+ATU0LgEjIg4BHQEjJzQ+ATMyHgEVFAYPAQ4BByEVAacB9L3+DP6EHE0lIlFBCoQChSAq
thcdER8VFCESqgEja2xTZS0fIZMZJg4BFAbn+RkCJwOTFxh3AyU+KPuX/dk6MpFFAS4meDxARRsbSUSRRn2uWlaNVU6FN/UrXDSK
AAAABABaAAAFiwbnAAMADwAaAB0AACEBMwkBEQ4BIzU+AjczEQE1ITUTMxEzFSMVATMRAacB9L3+DP6EHE0lIlFBCoQDC/7f4d9F
Rf7UjQbn+RkCJwOTFxh3AyU+KPuX/dnAcgL3/RuEwAFEAhwABABTAAAFnwbnAAMAMwA+AEEAACEBMwkBIiY9ATMVFBYzMjY1NCYr
ATUzPgI1NC4BIyIOAR0BIzU0NjMyFhUUBgceARUUBgE1ITUTMxEzFSMVATMRAdoB9L3+DP6lfG2gHDMzHC1CGRUnMxkUIxcbIA6i
b3x6dC47QCx1Avz+3+HfRUX+1I0G5/kZAlaWl0ZGV0tYW2VihwEZQ0A7PxgdQTcaHpGKj4xVdxUdi2Scof2qwHIC9/0bhMABRAIc
AAAAAQCVAAABdgD2AAMAADM1MxWV4fb2AAAAAQB1/q4BlQEMAAYAABsBIxEhEQOsRn0BIGb+rgFSAQz+/f6lAAAAAAIAiAEOAaMF
GwADAAcAABMRIREBESERiAEb/uUBGwQOAQ3+8/0AAQ3+8wAAAgCE/5UBswUbAAYACgAAFxMjESERCwERIRG4ToIBL22+ARtrAWoB
Fv7z/o0EeQEN/vMA//8AlQAABAYA9gAmAJMAAAAnAJMBSAAAAAcAkwKQAAAAAgBzAAABjwbgAAMABwAAEwMhCwERIRHMWQEcVbwB
BAGnBTn6x/5ZAQD/AP//AIT/FAGgBfQADwCYAhMF9MAAAAIAeAAAAy8G9QAeACIAABMRPgM1NCYjIgYdASE1ND4CMzIeAhUUDgEH
FQMRMxH7a3g3DhI8QRf++yBOhWZyi0gZMI2L5ugB7gE8G013soFqZ2ZvsNhRkXJBQn+5eK3tlSi+/hIBK/7VAAAA//8Aof7lA1gF
2gAPAJoD0AXawAAAAQCEAu4BawPjAAMAABM1MxWE5wLu9fUAAQClAcMCuAQHAAsAAAEiJjU0NjMyFhUUBgGugImJgICKigHDm4eH
m5uHh5sAAAAAAQBbA3kDZQaJABEAAAETByctATcXAzMDNxcNAQcnEwGCI+dfAQT++F/qIrwc5F/++AEIX+QcA3kBI7ake3OkrQEa
/uqtpHd/o7P+4wAAAAACAIwAAARuBuAAGwAfAAAzEyM1MxMjNTMTMwMzEzMDMxUjAzMVIwMjEyMDEzMTI5lxfqA3lLZw2XG8cNlv
e503kbRy2HG8cZO9N70CQ64BFq0CLP3UAiz91K3+6q79vQJD/b0C8AEUAAEAVgAAAuwG6QADAAAzATMBVgGr6/5UBun5FwABAGAA
AALoBuAAAwAAIQEzAQH7/mXuAZoG4PkgAAAAAAEAWQKVAjcDRAADAAATNSEVWQHeApWvrwAAAAABAFoB/QJeAuUAAwAAEzUhFVoC
BAH96OgAAAAAAQB4Af0CfALlAAMAABM1IRV4AgQB/ejoAAAAAAEAPAH9BEQC5QADAAATNSEVPAQIAf3o6AAAAAABADD/LQK7/+QA
AwAAFzUhFTACi9O3twABAIH/eAIWBx8AFwAABSIuAjURND4CMxUiDgIVERQeAjMCFnCbXysrX5twLTcdCgodNy2IJ2OviAQliK9j
J8gVNl9L+9NLXzYVAAAAAQBW/3gB6gcfABcAABc1Mj4CNRE0LgIjNTIeAhURFA4CVi03HQoKHTctcJteKytem4jIFTZfSwQtS182
FcgnY6+I+9uIr2MnAAAAAAEAhf+HAqIG9QAoAAAFIi4BNRE0LgEjNTI+ATURND4BOwEVIg4BHQEUDgEHHgIdARQeATMVAmZ8lkQP
OkJCOg9Elnw8PDwTGERDQ0QYEzw8eTyTgwETVV4n8CdfVAETg5M8xxhCPvZ+i0UUFEWLfvY+QhjHAAAAAAEAhf+HAqIG9QAoAAAX
NTI+AT0BND4BNy4CPQE0LgEjNTMyHgEVERQeATMVIg4BFREUDgEjhT07ExhFQ0NFGBM7PTx8lkQPO0FBOw9Elnx5xxhCPvZ+i0UU
FEWLfvY+QhjHPJOD/u1UXyfwJ15V/u2DkzwAAQCzAAACigbgAAcAADMRIRUjETMVswHXzc0G4ND6wdEAAAAAAQCHAAACXgbgAAcA
ADM1MxEjNSERh83NAdfRBT/Q+SAAAAAAAQBQ/rwBmwECAAYAABsBIxEhFQOKTogBS23+vAFEAQL5/rMAAgCX/osDswEFAAYADQAA
ARMjESEVAyETIxEhFQMCok6HAUpt/YpOhwFKbf6LAXUBBf3+gwF1AQX9/oMAAgCMBHUDqQbvAAYADQAAATUTMwMzESE1EzMDMxEC
Xm6kTof8426kTocEdf0Bff6M/vr9AX3+jP76AAAAAgCbBHUDuAbvAAYADQAAARMjESEVAyETIxEhFQMCpk6HAUtu/YpOhwFLbgR1
AXQBBv3+gwF0AQb9/oMAAQB3BCkB1AbvAAYAABMREzMDMxF3iJldmQQpAQ8Bt/5S/ugAAQCBBCkB3gbvAAYAABsBIxEhEQO8XpkB
XYgEKQGtARn+8P5KAAAAAAIAWAFHBG0EhgAGAA0AAAkBEQERDQEJAREBEQ0BBG3+FQHr/sgBOP3W/hUB6/7IATgBRwEdARMBD/70
jZb+8AEdARMBD/70jZYAAAACAJcBRwSrBIYABgANAAABES0BEQERAREtAREBEQLAATj+yAHr++wBOP7IAeoBRwEQlo0BDP7x/u3+
4wEQlo0BDP7x/u0AAAABADkBRwIkBIYABgAACQERARENAQIk/hUB6/7IATgBRwEdARMBD/70jZYAAAEAiwFHAnYEhgAGAAATES0B
EQERiwE4/sgB6wFHARCWjQEM/vH+7QACAKoEZQMMBuAAAwAHAAATAzMDIQMzA/FH9UIBAUb0QgRlAnv9hQJ7/YUAAAEAZARlAVIG
4AADAAATAzMDoDzuQQRlAnv9hQACAG7/uQVwBu8AOABFAAAlBiwBAhE0EjYkMzIEEhEUDgEjIiYnDgEjIi4BNTQ+AjIXERQWMzI+
ATU0LgIjIgYCFRQSFgQ3ATI+ATURJg4CFRQWBI3k/n7+5J1SqQEJt8IBA4JBg2Q9chgTSEpJd0YcRoDHjx8qJDIaJV6ngbDYYm3V
ATbI/oQmMRlDWDMVNQpRIdcBgwEQ2gFb9ILM/n7+7Z/whXFqb31jy5tZu55gQf30XnlHrZqB771uu/6k8eL+x6gRRQFhRXJBAZEb
HmSbYoyZAAMASf/sBBEG9QAjAC8APQAABSImNTQ+ATcmAjU0NjMyHgEVFA4BBxM+ATcXDgEHEyMnDgInMj4BNwMOAgcGFhM+ATU0
JiMiDgIVFBYBipWsUH9HPVKxkmqMRkJqPoEnXTptPl8snvg5JVdsFh40MhqbJz8mAgNFpDpKKjsjLBcIKxTNwWe9sVOfAQ1JqrRR
m29dr6VP/r9Bi0W4RahU/o+CLEQm5SI9KgFoNGZkMV9jA6dLkklWTBwvOBwomwAAAAEAbQAAA80G4AAPAAAhES4BNTQ+AjMhESMR
IxEBuqilRIbHgwFMwo8EPxOmpWR/RRv5IAX3+gkAAgBw/+wDVwb1AD0ASwAABSImPQEhFRQWMzI2NTQuAS8BLgE1NDY3LgE1ND4B
MzIWHQEhNTQmIyIOARUUHgEfAR4CFRQOAQceARUUBgM+ATU0LgEnDgEVFB4BAeixxwEpNCQjIkNpOkI7Vj49PT5kpWGrvv7yJyof
JREqQSFYMmFBKkUpR1TFdRIbHkY8FhcxShSs0B8eWjMkLytLTSwyLYFgSpY5OJtPc5pPrMkkKUo3FSkdGj47Fz0iYIBTMWVdJkGJ
Z5eiAvMeQhkZODcZIDoZKEEvAAAAAwBMAMwFbgXuABMAJQBFAAAlIi4CNTQ+AjMyHgIVFA4CJzI+AjU0LgEjIg4CFRQeATciJjUR
NDYzMhYdASM1NCYjIgYVERQWMzI2PQEzFRQGAt2M77NjY7PvjIzvs2Njs++MbLaGSoHgkWy2hkqB4Y9og3N8ZW6lFxccEBcVFxep
Ycxjs++MjO+zY2Oz74yM77NjgVKSv22S749Skr9tkfCPWnZqAZF+gmNlmWUmJyMd/mcWKyEglaNtbgAEAF4AzQWABe8AFAAcAC4A
QgAAAREhMhYdARQGBx4BFREjETQuASMREzMyNjU0JiMTMj4CNTQuASMiDgIVFB4BFyIuAjU0PgIzMh4CFRQOAgIRASFjRSQ2KCe4
DyAZATATEiA1H2y2hkqB4JFstoZKgeGQjO+zY2Oz74yM77NjY7PvAa4DVGxcJ0VUEQc+Nf6/AUwZGAf+fAIXJyc1HPzqUpK/bZLv
j1KSv22R8I+BY7PvjIzvs2Njs++MjO+zYwACAFIB+wYZBuAADgAWAAABESEbASERIxETAyMDExEhESM1IRUjEQK2AR+UkAEgvAed
uaUH/XeVAeqPAfsE5fyTA237GwHpAdn8PgPC/if+FwQ9qKj7wwAAAgBoBEsDKwbvAA8AHwAAASIuATU0PgEzMh4BFRQOAScyPgE1
NC4BIyIOARUUHgEByWufV1efa2ufWFifai0/IiI/LSxAIiJABEtRl2pql1FRl2ppmFG1KkgrLEcqKkcsK0gqAAEAlv+sAYkHRwAD
AAAXETMRlvNUB5v4ZQAAAAACAHr/rAGYBuAAAwAHAAAXESERAREhEXoBHv7iAR5UAyj82AP3Az38wwAAAAIANf/sA4kG9AALADIA
ABM1MzUjNSEVIxUzFQMiLgE1ETQ+AjMyHgIdASE1NCYjIgYVERQeATMyNj0BIRUUDgE1jY0CDfT0N4CqVShalm5kjVkp/v0sQkkx
FTItRDABB06pAtWQYYiIYZD9F3bjoQL/ecKKSkF6rWzy4YJ7hXf8ylx1N4CL/Pmn324AAwBu/wUDTwbmAAMABwAyAAABNTMRAzUz
FSciLgI1ETQ+ATMyHgIdASE1NC4BIyIOARURFB4BMzI+AT0BIRUUDgIBoHFxcSNzllUiPqeeYYZSJf8ADCouLTITES8uLS0OAQAk
UogF5//+//kg///pR4bAeQHmpu6APHGgZKWuQV0xMl9C/VxEYDM1YEGymGepeEEAAAIAfQH9BAoFigAbACoAAAEnNyY1NDcnNxc2
MzIXNxcHFhUUBxcHJwYjIic3Mj4BNTQmIyIOARUUHgEBEpVbNTRalVdheXlhV5ZaNjZalllcfHxc2EBdNHBhP100M14B/ZZbYnR1
YVqWWDc2V5VaYXZ2YlqVWDQ1jz1mPl99PGQ+PmU8AAMAUP8kAx8G4AADAAcANgAABREzEQMRMxEDIiY9ATMVFBYzMjY1NC4BLwEu
ATU0NjMyHgEdASM1NCYjIgYHBh4BHwEeARUUBgGVkJmQYrWw+TA2NDIdPTCHXVyzsHKWSu0tNjUyAgEWLyaOcGus3AER/u8GvAEA
/wD6I87qYXliZkZWMl5bK3pUw3a/sVW+oFJjY2Y7SihNSSOBZdyAvcMAAAAAAQBSAAADwwb1ADIAADM1PgM1NCYnIzUzJy4BNTQ2
MzIeAR0BIzU0LgEjIg4BFRQWHwEhFSEeARUUDgEHIRVSPV9BIgcI5r01HiDR2XqlVPQdPC0yTCoiFzoBTf7lCAksUjoCG80bTGeH
VSRPJb6bWYEru81XsoeHkzdNKhxDOjB+TL++KVMlZZ5tHOIAAAAAAgARAAADXQbgAAsAFQAAEzUzNSM1IRUjFTMVAREBIRMzEzMB
EV729gKo4OD+Mv7ZAQCuBJv//ucBO5mXl5eXmf7FAr8EIf1uApL73/1BAAABAF4BpQLJBCYACwAAATUjNTM1MxUzFSMVATja2rbb
2wGl6bHn57HpAAAAAAEAPAH9AkAC5QADAAATNSEVPAIEAf3o6AAAAAABACwBOgKaA6gACwAAEyc3JzcXNxcHFwcn0KSTk6STk6ST
k6STATqkk5Okk5Okk5OkkwAAAwBeAO0CxgT6AAMABwALAAATNSEVAREhEQERIRFeAmj+NwEq/tYBKgJ+6Oj+bwEq/tYC4wEq/tYA
AAAAAgBoAiUCagQ0AAMABwAAEzUhFQE1IRVoAgL9/gICAiW9vQFXuLgAAAEAWgDuApgE8AAGAAA3ES0BEQERWgGM/nQCPu4BE+zz
ARD+kv7bAAABAEEA7gJ+BPAABgAAJQERARENAQJ+/cMCPf50AYzuAXEBJAFt/u3s8wAAAAIAdgBwAuIEXAALAA8AAAE1IzUzNTMV
MxUjFQE1IRUBUNrattzc/pYCBAHb6bHn57Hp/pW3twAAAQBkAyoD8QSfABkAAAEnPgEzMh4CMz4BNxcOAyMiLgIjIgYBEKwmeVgn
cHRhGA82E7oIK0JRLStpbWYoJCcDNVJ/ix0nHQIwPSoebXJOHyofLgAAAQBhAbcDOgPTAAUAAAERITUhEQJa/gcC2QG3ATDs/eQA
AAAAAQByA0QDkwbgAAYAABsBIRMhCwFy8QE/8f8AkJADRAOc/GQCyP04AAIAev73A3MF3AAUABgAAAUiLgE1ESERFBYzMjY1EyER
ITUOAQEhESEBhVl3OwEKKkNGMwEBCP73HGr+lgEL/vUTUJ94BIj7oVZgbUcEYfoknExjAfb9FAAFAIL/6wggBvUAAwAVACMANQBD
AAAhATMJASIuATURND4BMzIeARURFA4BJzI2NRE0JiMiBhURFBYBIi4BNRE0PgEzMh4BFREUDgEnMjY1ETQmIyIGFREUFgKWAq3M
/Vz+aXaWRkOVenuUQ0aVd0EvLERDLS8FOnaWRkOVenuVQ0aWd0EwLURDLS8G4PkgAkRbvJIBZpS4Vla4lP6akrxbvFNYAexXTE1W
/hRYU/zrW7ySAWaUuFZWuJT+mpK8W7xTWAHsV0xNVv4UWFMAAAAAAQA5AAAC6gbnAAMAADMBMwE5AdXc/ioG5/kZAAIAMgZoAzAH
SgADAAcAAAE1IRUhNSEVAhYBGv0CARoGaOLi4uIAAAABADIGZgE9B0wAAwAAEzUhFTIBCwZm5uYAAAAAAQAyBmgBmQgFAAMAABMD
IRP9ywEJXgZoAZ3+YwAAAAABADIGaAGZCAUAAwAAGwEhAzJeAQnLBmgBnf5jAAAAAAEAMgZoAtkHuQAGAAAbASETIycHMr0BLrz9
VlYGaAFR/q/s7AAAAAACADIGaAIECCgACwAXAAABIiY1NDYzMhYVFAYnMjY1NCYjIgYVFBYBG218fG1ue3ttPDs7PDs8PAZogGBf
gYFfX4FeUjExUVExMVIAAQAyBmgCzwdnABoAAAEiLgEjIgcOAQcnPgIzMh4BOwE+ATcXBw4BAhosZGIqEAcQFQ6CFDhILCltZBkE
DhoQjgkWUwZoKSkCBB0aNERPIyUlAhgtHDBnSQAAAAABADIGmgJeB1AAAwAAEzUhFTICLAaatrYAAAAAAQAy/YIB5gAAABMAABMi
JzUyPgE1NCYnNzMXHgEVFA4Bx05HX2MlYj4oUg9xc0OA/YIabyhBJURSDcSNJ4hQP25FAAABADIGNgJYBqMAAwAAEzUhFTICJgY2
bW0AAAD//wAyBmgDMAdKAAYA1wAA//8AMgZoAZkIBQAGANkAAP//ADIGaAGZCAUABgDaAAD//wAyBmgC2Qe5AAYA2wAA//8AMgZo
AgQIKAAGANwAAP//ADIGaALPB2cABgDdAAD//wAyBpoCXgdQAAYA3gAA//8AMv2CAeYAAAAGAN8AAAAAAAAAHAAoADQAQABMAFgA
ZACKAMgBAAEMATIBPgFWAWIBbgF6AYYBnAHWAe4B/AIIAhQCIAIsAk4CagJ6AoYCpgLAAswDAgMOAxoDJgMyA3ADfAOsA9QEAARA
BIQE0ATiBQgFFAUgBSwFOAVQBW4FjAWkBbAFxgYQBhwGKAY0BkAGTAZYBtIHDAdKB1YHjgfkCCYIMgg+CEoIVgh4CMQI6Aj0CQIJ
DgkaCSYJMgk+CVwJeAmGCZIJxgnoCfQKMAo8CkgKVApgCqQKsAsaC1ILjAvEC+AMJAxmDIgMrAy4DMQM0AzcDPQNHA04DWANbA14
DY4NyA4ODlIOgA6sDvAPJA9gD3gPtg/+EBwQVhCoEM4RIhFyEYoRxBIGEhQSaBKeEv4S/hL+EwoTHhM0E04TXhN0E34TtBO+E8oT
4hQKFD4UTBRcFGoUeBSGFJQUoBTGFOwVKBViFXQVhhWYFbYV1BXyFgQWGBY+FmIWeBaMFqIWsBcaF3oXlhgCGGAYwBjsGR4ZLBlC
GYgZ0hoUGmYarhrWGuwa+hsUGzIbRhtaG3AbjBu2G8gb3BwIHHAcfhySHKAcsBzAHNQc+h0oHTYdWB1mHW4ddh1+HYYdjh2WHZ4d
pgABAAAAAQCDkW4nl18PPPUIAwgAAAAAANxxDbwAAAAA3HEaUP+O/YIIIAksAAAABgACAAAAAAAAAAEAAAk9/uMAAAih/4780Agg
AAEAAAAAAAAAAAAAAAAAAADpBB4AZgOfABwDnwAcA58AHAOfABwDnwAcA58AHAOfABwEzgA0A9gAhAPJAG4DyQBuA/AAhAPwAAgD
IACEAyAAhAMgAFADIAAlAyAAhAMXAIQD6ABuBBAAhAIfAIoCHwB7Ah//vAIf/5ECHwA+A7IAUwPVAIQC8ACEAywAhAWKAIQELQCE
BC0AhAPnAG4D5wBuA+cAbgPnAG4D5wBuA4QAXgPnAG4E0wBuA68AhAPWAJID5wBuA98AhANrAEkCwwASA/UAdwP1AHcD9QB3A/UA
dwP1AHcDogAmBVAALgOBACkDbgARA24AEQLsAD8DygBlA8oAZQPKAGUDygBlA8oAZQPKAGUDygBlBaMAawPmAIcDqgBuA6oAbgPm
AG4D9QBfA7EAbgOxAG4DsQBuA7EAWgOxAG4ClABCA94AZAP8AIcCGQCHAhkAiAIZAHgCGf+5Ahn/jgIZADsCLAA8AiwAPAPBAIcC
EwCEAtsAhAXgAIMD/ACDA/wAgwPKAG4DygBuA8oAbgPKAGYDygBuA28AbgPKAG4FqwBuA+YAhAPoAIUD4gBuArkAhANeAFAECACH
An4ALAPyAHoD8gB6A/IAegPyAHoD8gB6A1QALwTqADEDSAAbA1sAKwNbACsDWwArAtwASQT6ADkHEAA5BxAAOQSTADkEkwA5A58A
pgOMAJ8D8gBnAqQAKAO3AI0DwABpA7cAWgO3AHoDtwBmA7cAaAO3AF8DtwBDAnQATAM/ALYDWACeAz0AOQZUAFoF/wBaBhMAUwFv
AAABbwAAAhQAlQHoAHUCKwCIAjEAhASkAJUCAgBzAg0AhAOBAHgEFAChAeAAhANdAKUDwABbBQgAjAM6AFYDZABgArgAWQK4AFoC
9AB4BIEAPALsADACawCBAmsAVgMeAIUDHgCFAvwAswL8AIcB5ABQA/gAlwQGAIwENQCbAkoAdwJKAIEFGABYBRgAlwJeADkC1wCL
A7AAqgGnAGQF3gBuBBwASQRfAG0DtgBwBboATAXeAF4GjABSA5MAaAIZAJYCEgB6A+cANQMUAG4EhwB9A4YAUAQ1AFIDYgARAygA
XgJ9ADwCxgAsAyQAXgLSAGgC2gBaAtoAQQNWAHYEXQBkA7MAYQQGAHID8gB6CKEAggM9ADkAAAAyAAAAMgAAADIAAAAyAAAAMgAA
ADIAAAAyAAAAMgAAADIAAAAyA2IAMgHLADIBywAyAwsAMgI2ADIDAQAyApAAMgIYADIAAQAAAOkAVwAFAE4ABAABAAAAAAAAAAAA
AAAAAAMAAQAAAAkAcgADAAEECQAAAK4AugADAAEECQABAA4ArAADAAEECQACAA4AngADAAEECQADADQAagADAAEECQAEAB4ATAAD
AAEECQAFABoAMgADAAEECQAGAB4AFAADAAEECQEAAAwACAADAAEECQEFAAgAAABCAG8AbABkAFcAZQBpAGcAaAB0AEEAbgB0AG8A
bgBpAG8ALQBSAGUAZwB1AGwAYQByAFYAZQByAHMAaQBvAG4AIAAxAC4AMAAwADIAQQBuAHQAbwBuAGkAbwAgAFIAZQBnAHUAbABh
AHIAMQAuADAAMAAyADsAbgBlAHcAdAA7AEEAbgB0AG8AbgBpAG8ALQBSAGUAZwB1AGwAYQByAFIAZQBnAHUAbABhAHIAQQBuAHQA
bwBuAGkAbwBDAG8AcAB5AHIAaQBnAGgAdAAgADIAMAAxADMAIABUAGgAZQAgAEEAbgB0AG8AbgBpAG8AIABQAHIAbwBqAGUAYwB0
ACAAQQB1AHQAaABvAHIAcwAgACgAaAB0AHQAcABzADoALwAvAGcAaQB0AGgAdQBiAC4AYwBvAG0ALwBnAG8AbwBnAGwAZQBmAG8A
bgB0AHMALwBhAG4AdABvAG4AaQBvAEYAbwBuAHQAKQAAAAMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC4Af+FsASNAA==
"""


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
