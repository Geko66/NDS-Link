# NDS Link: implementación de referencia en Python (protocolo v2)

> **Nota:** esta es la primera versión, que se conserva como referencia y especificación. La versión que se distribuye es la de Rust, en la raíz del repositorio. Usa el protocolo v3 cifrado y **no es compatible** con esta. Las correcciones M1 y M3 de la auditoría de la versión Rust todavía no se han llevado aquí.

Para jugar al **multijugador inalámbrico local de la Nintendo DS** (modo LAN de melonDS) entre PC de redes distintas, sin VPN ni servidores de pago.

## Objetivo
- **Fase 1 (en curso):** un túnel para el modo LAN de melonDS por Internet, con códigos de sala, perforación de NAT, redundancia y reconexión.
- **Fase 2:** netplay por entradas (lockstep) en una versión modificada de melonDS (GPLv3), para partidas estables con ping alto.

## Cómo se usa (Windows, Python 3.12, sin dependencias)
Anfitrión:
```powershell
python -m ndslink host --name Ana
```
Muestra un **código de sala** `NDS-...`. Pásalo solo a tus jugadores: es la contraseña de la sala. Después, en melonDS: *Multiplayer → Host LAN game*.

Cada jugador:
```powershell
python -m ndslink join NDS-XXXXX-XXXXX-... --name Luis
```
Después, en melonDS: *Multiplayer → Join LAN game → conexión directa a* **`127.77.0.1`**.

Si un jugador no logra conectar en 4 s, el programa le muestra un **código de unión** `NDSJ-...`. El anfitrión lo pega en su ventana y se perfora la NAT en ambos sentidos. Si tampoco así funciona (NAT simétrica u operador con CG-NAT), el anfitrión debe abrir el puerto UDP 47064 en su router y arrancar con `--public IP:47064`.

Las dos ventanas aceptan las órdenes `estado` (ping y paquetes) y `salir`.

| Opción | Uso |
|---|---|
| `--redundancy 1-4` (2 por defecto) | Copias de cada paquete. Con pérdidas en la red, 3 reduce los cortes a cambio de más ancho de banda. |
| `--port` | Puerto UDP del túnel. 47064 en el anfitrión; automático en el cliente. |
| `--public ip:puerto` | Dirección pública si el anfitrión ha abierto el puerto en el router. |
| `--no-stun` / `--stun host:puerto` | Desactiva o cambia el servidor STUN (por defecto `stun.l.google.com:19302`, que ve tu IP pública). |
| `--game-port` | Puerto LAN del emulador (7064 en melonDS). |

## Arquitectura
Verificada en `src/net/LAN.cpp` de melonDS:
- Usa ENet en el puerto UDP fijo **7064** y descubrimiento por broadcast en el 7063.
- El anfitrión envía la lista de jugadores con la IP de cada uno (`Player.Address`).
- Con 3 o más jugadores, los clientes se conectan **también entre sí** a esas IP y solo aceptan una conexión si su IP de origen está en la lista.

El túnel lo resuelve con IP virtuales iguales en todos los PC:
```
 PC de Luis (jugador 2)                         PC de Ana (anfitrión, jugador 1)
 melonDS ──► 127.77.0.1:7064 [puente] ══ túnel UDP ══► [puente 127.77.0.2:7064] ──► melonDS 127.0.0.1:7064
                                         HMAC + nº de secuencia
```
- **Puentes:** en cada PC hay un socket `127.77.0.<jugador remoto>:7064` por cada jugador remoto. Comparten puerto con melonDS (`0.0.0.0:7064`); está comprobado en Windows que pueden convivir y que se conserva la IP de origen.
- **Topología:** en estrella. El anfitrión reenvía el tráfico entre clientes, de modo que cada cliente solo atraviesa una NAT.
- **Protocolo v2** (`protocol.py`):
  - cabecera de 16 B y etiqueta HMAC-SHA256 truncada a 16 B;
  - el saludo se autentica con la clave de la sala e intercambia un Diffie-Hellman efímero (MODP de 2048 bits, RFC 3526);
  - de ahí salen dos claves de sesión, una por sentido y por jugador;
  - el anfitrión no da por conectado a un jugador hasta que recibe un paquete con su clave nueva;
  - para reconectarse a una sesión activa hace falta una prueba de reanudación, y nunca se acepta una clave DH ya usada;
  - hay límites de tasa para el DH y para los paquetes que no se autentican, y una dirección nueva solo se adopta cuando responde;
  - una ventana antirreenvío con secuencias de 64 bits descarta los paquetes repetidos y los duplicados de la redundancia.
- **Estabilidad:**
  - redundancia configurable;
  - ping cada 1 s y expulsión de un jugador tras 10 s sin respuesta;
  - reconexión automática que conserva el mismo número de jugador, para que melonDS no note el corte;
  - seguimiento del cambio de puerto en la NAT;
  - se ignoran los errores ICMP de UDP en Windows (`SIO_UDP_CONNRESET`).
- **NAT:** STUN para descubrir la IP pública, IP de la LAN y perforación con el código de unión.

## Límites conocidos
- El inalámbrico local de la DS es muy sensible a la latencia. melonDS espera cada trama MP unos 25 ms (`MPRecvTimeout`) y descarta paquetes con más de 16–32 ms de desfase. **Con ping de un solo sentido por encima de unos 15–25 ms habrá ralentizaciones o cortes**, y depende mucho del juego. El túnel no puede eliminar esa limitación física; para eso está la Fase 2.
- Solo melonDS. DeSmuME no emula el inalámbrico local y NO$GBA solo funciona dentro del mismo PC. Para el online WFC se usa Wiimmfi o WiiLink WFC (pendiente un asistente, NDS-14).
- No hay descubrimiento automático de salas en melonDS: hay que usar la conexión directa a `127.77.0.1`.
- Todos los jugadores deben usar la misma versión de melonDS, porque la lista de jugadores se envía como un `memcpy` de una estructura.
- Solo Windows: en Linux y macOS, compartir el puerto 7064 con otra IP de loopback necesita ajustes (NDS-12).
- El tráfico va autenticado, pero no cifrado: nombres, IP y datos del juego viajan en claro.
- Un miembro de la sala puede enviar datos de juego arbitrarios al melonDS de los demás o saturarlos a través del anfitrión (riesgos residuales S7 y N6).
- La primera entrada de cada jugador solo la protege la clave común. Un miembro malicioso que además esté en la ruta del otro jugador podría interceptarla. La solución son invitaciones por jugador (NDS-17).
- Usa el nombre por defecto `jugador` o uno que no te identifique, porque lo ve toda la sala.
- Cada usuario aporta sus propias ROM, BIOS y firmware; no se distribuyen.

## Estado
- v0.2.0:
  - núcleo y protocolo v2 hechos, tras la auditoría de seguridad y su reauditoría (véase `docs/AUDITS.md`): no queda ningún hallazgo alto ni medio sin corregir; los riesgos residuales están documentados;
  - 47 tests en verde, incluidas las regresiones de cada ataque;
  - prueba de la herramienta extremo a extremo con 20 de 20 idas y vueltas.
- Pendiente:
  - probarlo con melonDS real entre dos redes (NDS-10);
  - comprobar la opción de conexión directa en la interfaz de melonDS (NDS-11).

## Pruebas
```powershell
pip install pytest
python -m pytest
```
