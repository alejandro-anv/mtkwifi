# mtkwifi

Muestra **todos los dispositivos de una red MikroTik**: los conectados por WiFi, con el punto de acceso, la banda, la señal y la velocidad, y los conectados por cable, con el MikroTik y el puerto exactos por los que entran.

Está pensado para redes con **CAPsMAN de RouterOS 7** (paquete `wifi`): un router hace de *manager* y varios puntos de acceso cableados (CAP) emiten el mismo SSID. También lee el paquete `wireless` clásico, por ejemplo una red IoT que emita el propio router.

Es **un único fichero Python** que solo usa la biblioteca estándar. Si PyQt6 está instalado y hay entorno gráfico, abre una ventana con estilo **LCARS** (la interfaz de los ordenadores de *Star Trek*); si no, saca una tabla en la terminal.

![Ventana principal](docs/ventana-lcars.png)

> Las capturas se han hecho con `--demo`, una red inventada.

## Qué muestra

| Columna | De dónde sale |
|---|---|
| Equipo MikroTik | Punto de acceso del cliente WiFi o MikroTik (router, AP, switch) al que está enchufado el dispositivo por cable |
| Nombre | Nombre editado a mano › comentario del lease DHCP › *host-name* DHCP › nombre visto por el AP › DNS estático |
| IP | Tabla ARP del manager (prefiere entradas alcanzables) o lease DHCP |
| MAC / Fabricante | Fabricante por OUI; las MAC aleatorias de los móviles aparecen como «MAC privada» |
| SSID / Puerto | SSID para WiFi; puerto físico (`⇌ ether4`) para cable |
| Banda | 2,4 / 5 / 6 GHz y estándar (n, ac, ax), o «Cable» |
| Señal | dBm, con barras de color |
| TX / RX | Velocidad de enlace en Mbps |
| Conectado | Tiempo desde que se asoció |

## Funciones

- **Ventana LCARS**: marco con codos, columna lateral de botones de color con sus atajos y resumen en píldoras. Tiene buscador, filtro por equipo, botón para ocultar los dispositivos por cable y auto-refresco. Las columnas se pueden ordenar, redimensionar y mover; el programa recuerda su disposición.
- **Editar nombres** con doble clic en la columna Nombre o F2. El nombre se guarda en local y, si el lease DHCP es estático, también como comentario del lease en el router. Un lease dinámico se puede convertir en reserva estática desde el mismo diálogo.
- **Desconectar** un cliente WiFi (Supr) para forzarlo a elegir de nuevo punto de acceso. Útil con dispositivos que se quedan «pegados» a un AP lejano.
- **Ping** (Ctrl+P) y **nmap rápido** (Ctrl+M) sobre el dispositivo seleccionado, con la salida en directo.
- **Dispositivos por cable**: se consulta la tabla de hosts del bridge de todos los MikroTik de la LAN (las CAP y los vecinos MNDP). Así se localiza el equipo y el puerto exactos, aunque haya MikroTik encadenados.
- **Modo texto** con colores, agrupado por equipo, y salida **JSON** para scripts.

![Modo texto](docs/modo-texto.png)

<p align="center">
  <img src="docs/ventana-menu.png" alt="Filtrado por punto de acceso, con el menú contextual" width="58%">
  <img src="docs/editar-nombre-lcars.png" alt="Editar el nombre de un dispositivo" width="38%">
</p>

## Requisitos

- Python 3.10 o superior.
- PyQt6, solo para la ventana (`dnf install python3-pyqt6`, `apt install python3-pyqt6` o `pip install PyQt6`). Sin PyQt6 funciona en modo texto.
- `ping` y `nmap`, solo para esas dos herramientas.
- La API de RouterOS activa en los MikroTik (`/ip service enable api`, puerto 8728, o `api-ssl` en el 8729).

## Instalación

```bash
curl -O https://raw.githubusercontent.com/alejandro-anv/mtkwifi/main/mtkwifi.py
chmod +x mtkwifi.py
./mtkwifi.py --instalar      # opcional: lanzador en el menú del escritorio, con icono
```

Para probarlo sin routers:

```bash
./mtkwifi.py --demo
```

## Configuración

La primera vez que se ejecuta pide el router *manager*, el usuario y la contraseña, y ofrece guardarlos en `~/.config/mtkwifi.ini` con permisos 600. También se puede crear a mano:

```bash
./mtkwifi.py --config-ejemplo > ~/.config/mtkwifi.ini
chmod 600 ~/.config/mtkwifi.ini
```

```ini
[manager]
host = 192.168.88.1
user = mtkwifi
password = ...
port = 8728
ssl = no

[aps]
# Solo si el CAPsMAN no muestra los clientes de los AP:
# ap-salon = 192.168.88.3

[fabricantes]
online = yes
```

Se usan las mismas credenciales para todos los MikroTik. Permisos que necesita ese usuario:

| Para | Política de RouterOS |
|---|---|
| Listar dispositivos | `read`, `api` |
| Guardar nombres en el router, desconectar clientes | además `write` |

Ejemplo de usuario con lo justo:

```
/user group add name=mtkwifi policy=read,write,api
/user add name=mtkwifi group=mtkwifi password=...
```

## Uso

```text
mtkwifi.py                     ventana (o tabla si no hay entorno gráfico)
mtkwifi.py -t                  tabla en la terminal
mtkwifi.py -t -w 5             tabla que se refresca cada 5 s
mtkwifi.py -t -o senal         ordenada por señal (ap, ip, nombre, senal)
mtkwifi.py --json              JSON
mtkwifi.py -W                  solo WiFi, sin los dispositivos por cable
mtkwifi.py -n 192.168.88.40 "Móvil de invitados"     poner nombre ("" lo borra)
mtkwifi.py -n AA:BB:CC:DD:EE:FF "Tablet" --estatica  y fijar su lease en el router
mtkwifi.py --ping impresora    ping (acepta IP, MAC o nombre)
mtkwifi.py --nmap nas          nmap -Pn -F -T4 --open
mtkwifi.py --demo              red inventada, sin routers
```

En la terminal, Ctrl+C cierra también la ventana gráfica.

## Cómo funciona

Todo se consulta por la API de RouterOS (implementada en el propio programa, sin dependencias):

1. **Manager**:
   - Clientes de `/interface/wifi/registration-table` (CAPsMAN ya incluye los de todas las CAP) y de `/interface/wireless/registration-table`.
   - Para saber a qué AP pertenece cada interfaz: el campo `cap` de `/interface/wifi` y `/interface/wifi/radio`.
   - Para IP y nombres: `/ip/arp`, `/ip/dhcp-server/lease` y `/ip/dns/static`.
2. **Dispositivos por cable**:
   - Equipos de `/interface/bridge/host` del manager que no son clientes WiFi.
   - Para ubicarlos, consulta en paralelo la misma tabla en cada MikroTik de `/interface/wifi/capsman/remote-cap` y `/ip/neighbor`.
   - En cada equipo, el puerto de subida es aquel por el que ve las MAC del manager.
   - El dispositivo se asigna al MikroTik más cercano que lo vea en otro puerto.
   - Solo aparecen los que han tenido tráfico recientemente: la tabla de hosts caduca a los pocos minutos.
3. **Fabricante**:
   - Se busca primero en las bases OUI locales (las de `nmap` y `hwdata`).
   - Si no aparece, se consulta [macvendors.com](https://macvendors.com). Solo se envía el prefijo de 3 bytes, nunca la MAC completa.
   - Todo queda en caché en `~/.cache/mtkwifi/fabricantes.json`.
   - `online = no` desactiva la consulta externa.

## Ficheros

| Fichero | Contenido |
|---|---|
| `~/.config/mtkwifi.ini` | Conexión al router (600) |
| `~/.config/mtkwifi-nombres.json` | Nombres editados, por MAC (600) |
| `~/.cache/mtkwifi/fabricantes.json` | Caché de fabricantes por OUI |
| `~/.config/zener/mtkwifi.conf` | Tamaño de la ventana y disposición de las columnas |

## Licencia

[GPL-3.0](LICENSE)

La interfaz usa la fuente [Antonio](https://github.com/googlefonts/antonioFont) (SIL Open Font License 1.1), incrustada en el programa junto con el texto de su licencia.
