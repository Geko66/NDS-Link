# NDS Link

Para jugar al **multijugador inalámbrico local de la Nintendo DS** (modo LAN de [melonDS](https://melonds.kuribo64.net/)) entre PC de redes distintas, sin VPN, sin cuentas y sin servidores.

Es un único `.exe` para Windows, con interfaz gráfica, y el tráfico va cifrado de extremo a extremo.

## Uso
1. **Anfitrión:**
   - abre `ndslink.exe`, escribe tu nombre y pulsa **Crear sala**;
   - con **Copiar código**, envía el código `NDS-…` a tus amigos por Discord, WhatsApp o donde sea. Es la contraseña de la sala: pásalo solo a tus jugadores;
   - en melonDS: abre el juego → *Multiplayer* → *Host LAN game*.
2. **Cada jugador:**
   - abre `ndslink.exe`, pega el código y pulsa **Unirse**;
   - en melonDS: *Multiplayer* → *Join LAN game* → conexión directa a la IP que muestra el programa (`127.77.0.1`).
3. **Si alguien no consigue entrar en unos segundos:**
   - el programa le muestra un código `NDSJ-…`;
   - lo envía al anfitrión, que lo pega en **Abrir camino**;
   - si aun así no conecta (NAT simétrica u operador con CG-NAT), el anfitrión debe abrir el puerto UDP 47064 en su router.

También funciona en modo consola:
```
ndslink host --name Ana
ndslink join NDS-XXXXX-XXXXX-...
ndslink --help
```

## Requisitos y límites
- Windows 10/11 o Server 2019+. La interfaz usa DirectX 12 o Vulkan, con modo por software si no hay tarjeta gráfica.
- **melonDS en su modo LAN**, y la **misma versión de melonDS** en todos los PC. DeSmuME no emula el inalámbrico local y NO$GBA solo funciona dentro del mismo PC.
- **Latencia:**
  - el inalámbrico de la DS es muy sensible: melonDS espera cada trama unos 25 ms;
  - con ping de más de unos 15–25 ms en un sentido habrá ralentizaciones o cortes, según el juego;
  - el túnel añade menos de 0,3 ms, pero no puede eliminar la distancia física.
- Cada usuario aporta sus propias ROM, BIOS y firmware; no se distribuyen.
- El `.exe` no lleva firma digital, así que Windows SmartScreen puede avisar la primera vez.

## Cómo funciona
- **El problema:** el modo LAN de melonDS usa ENet en el puerto UDP 7064. Con 3 o más jugadores, los clientes también se conectan **entre sí** con las IP que el anfitrión reparte en la lista de jugadores. Un simple redireccionador de puertos no basta.
- **IP virtuales:** NDS Link da a cada jugador una IP virtual de loopback, `127.77.0.<n>`, que es la misma en todos los PC.
- **Puentes:** en cada PC abre un puente UDP por jugador remoto (`127.77.0.<n>:7064`). Lo que melonDS envía a esa IP viaja cifrado hasta el PC correspondiente, y allí se entrega desde la misma IP virtual que figura en la lista de jugadores.
- **Topología:** en estrella. El anfitrión reenvía el tráfico entre jugadores, de modo que cada jugador solo tiene que atravesar una NAT.
- **Cruce de NAT:** STUN para conocer la IP pública, IP de la LAN y perforación de NAT en ambos sentidos con el código de unión.
- **Estabilidad:**
  - redundancia configurable (cada paquete se envía 1-4 veces);
  - ping cada segundo;
  - reconexión automática que conserva el número de jugador, para que melonDS no note el corte;
  - una dirección nueva por cambio en la NAT se adopta solo cuando responde.

### Protocolo v3 (seguridad)
- **Cabecera** de 16 B (tipo, origen, destino y secuencia de 64 bits), autenticada como dato asociado.
- **Saludo:** XChaCha20-Poly1305 con una clave derivada del código de sala y nonce aleatorio de 192 bits. Sin el código no se puede ni empezar.
- **Intercambio de claves:** X25519 efímero en cada conexión, con HKDF-SHA256. Se obtienen claves ChaCha20-Poly1305 **por jugador y por sentido**, con el número de secuencia como nonce.
- **Protecciones:**
  - un paquete no se puede reflejar ni reutilizar en otra sesión;
  - un miembro no puede suplantar a otro;
  - un saludo reenviado no reabre sesiones;
  - las reconexiones exigen una prueba de reanudación;
  - hay límites de tasa para los saludos y para el tráfico no autenticado.
- **Riesgos residuales:**
  - un miembro de la sala puede enviar datos de juego arbitrarios al melonDS de los demás;
  - la primera entrada de cada jugador solo la protege la clave común de la sala.

## Compilar
```
cargo build --release      # target/release/ndslink.exe
cargo test --release       # tests unitarios y de extremo a extremo
```

## Rendimiento
Medido en un solo PC, con anfitrión y cliente reales y tráfico simulado de melonDS (paquetes de 300 B):

| | Rust (v0.3) | Python (referencia) |
|---|---|---|
| Ida y vuelta juego → túnel → juego | mediana 0,26 ms | mediana 0,64 ms |
| 5000 paquetes/s, redundancia 2 | 100 % entregados | 89 % entregados |
| 10 000 paquetes/s, redundancia 2 | 100 % entregados | — |

## Estado
- **v0.3.0:** primera versión en Rust, con interfaz gráfica:
  - pasó una auditoría de seguridad; los 3 hallazgos medios están corregidos;
  - 22 tests en verde;
  - la implementación de referencia en Python (protocolo v2, no compatible con esta versión) está en `python/`.
- **Pendiente:**
  - probarlo con melonDS real entre dos redes distintas;
  - confirmar la conexión directa por IP en la interfaz de melonDS;
  - un relé opcional para NAT simétrica;
  - invitaciones por jugador;
  - soporte para Linux y macOS.
