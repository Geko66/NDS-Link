//! Modo consola: `ndslink host` / `ndslink join NDS-...` (para usuarios avanzados y servidores).

use ndslink::net::{self, Options};
use ndslink::protocol::HOST_VID;
use ndslink::roomcode::parse_join_code;
use std::io::BufRead;
use std::net::SocketAddrV4;
use std::sync::mpsc;
use std::time::Duration;

const HELP: &str = "NDS Link — multijugador LAN de melonDS por Internet

Uso:
  ndslink                       abre la interfaz gráfica
  ndslink host [opciones]       crea una sala
  ndslink join CÓDIGO [opciones] se une a una sala

Opciones:
  --name NOMBRE        tu nombre en la sala (lo ven todos)
  --port PUERTO        puerto UDP del anfitrión (47064)
  --redundancy 1-4     copias de cada paquete (2)
  --game-port PUERTO   puerto LAN del emulador (7064)
  --public IP:PUERTO   dirección pública si has abierto el puerto en el router
  --no-stun            no consultar la IP pública
";

fn parse(args: &[String]) -> Result<(String, Option<String>, Options), String> {
    let mut it = args.iter();
    let cmd = it.next().cloned().unwrap_or_default();
    let mut opts = Options::default();
    let mut code = None;
    while let Some(a) = it.next() {
        let mut val = |name: &str| it.next().cloned().ok_or(format!("falta el valor de {name}"));
        match a.as_str() {
            "--name" => opts.name = val("--name")?,
            "--port" => opts.port = val("--port")?.parse().map_err(|_| "puerto inválido")?,
            "--game-port" => opts.game_port = val("--game-port")?.parse().map_err(|_| "puerto inválido")?,
            "--redundancy" => {
                opts.redundancy = val("--redundancy")?.parse().map_err(|_| "redundancia inválida")?;
                if !(1..=4).contains(&opts.redundancy) {
                    return Err("la redundancia debe estar entre 1 y 4".into());
                }
            }
            "--public" => {
                let ep: SocketAddrV4 = val("--public")?.parse().map_err(|_| "--public necesita IP:PUERTO (IPv4)")?;
                opts.public = Some(ndslink::roomcode::check_endpoint(ep)?);
            }
            "--no-stun" => opts.stun_server = None,
            s if !s.starts_with('-') && code.is_none() && cmd == "join" => code = Some(s.to_string()),
            s => return Err(format!("opción no reconocida: {s}")),
        }
    }
    if opts.port == 0 || opts.game_port == 0 {
        return Err("puerto inválido".into());
    }
    Ok((cmd, code, opts))
}

fn stdin_lines() -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if tx.send(line.trim().to_string()).is_err() {
                break;
            }
        }
        let _ = tx.send("salir".into());
    });
    rx
}

pub fn run(args: Vec<String>) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") || args.is_empty() {
        print!("{HELP}");
        return 0;
    }
    if args[0] == "--version" {
        println!("ndslink {}", ndslink::VERSION);
        return 0;
    }
    let (cmd, code, opts) = match parse(&args) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("{e}\n\n{HELP}");
            return 2;
        }
    };
    match cmd.as_str() {
        "host" => {
            let room = match net::open_host(&opts) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            println!("\nNDS Link {} — sala abierta en el puerto UDP {}\n", ndslink::VERSION, room.node.local_port());
            println!("Código de sala (pásalo SOLO a tus jugadores, es la contraseña de la sala):\n\n    {}\n", room.code);
            if !room.stun_ok {
                println!("Aviso: no se pudo averiguar la IP pública; solo funcionará en tu red local (o con --public).");
            }
            println!("En melonDS: Multiplayer > Host LAN game.");
            println!("Si un jugador no logra conectar, pega aquí su código NDSJ-... Órdenes: estado, salir.\n");
            for line in stdin_lines() {
                if line.eq_ignore_ascii_case("salir") || line.eq_ignore_ascii_case("exit") {
                    break;
                }
                if line.to_uppercase().starts_with("NDSJ-") {
                    match parse_join_code(&line) {
                        Ok(eps) => {
                            room.node.add_punch_targets(&eps);
                            println!("Abriendo camino durante 20 s...");
                        }
                        Err(e) => println!("Código no válido: {e}"),
                    }
                } else if line.eq_ignore_ascii_case("estado") {
                    let s = room.node.snapshot();
                    if s.players.is_empty() {
                        println!("Aún no hay jugadores.");
                    }
                    for p in s.players {
                        let ping = p.rtt_ms.map(|r| format!("{r:.0} ms")).unwrap_or("—".into());
                        println!("  jugador {:>2}  {:<16} ping {:>7}  enviados {}  recibidos {}", p.vid, p.name, ping, p.tx, p.rx);
                    }
                } else if !line.is_empty() {
                    println!("Orden no reconocida (estado, salir o un código NDSJ-...)");
                }
            }
            0
        }
        "join" => {
            let Some(code) = code else {
                eprintln!("Falta el código de sala.\n\n{HELP}");
                return 2;
            };
            let room = match net::open_client(&code, &opts) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            println!("\nNDS Link {} — conectando con el anfitrión...", ndslink::VERSION);
            let mut waited = Duration::ZERO;
            while !room.node.snapshot().connected {
                std::thread::sleep(Duration::from_millis(100));
                waited += Duration::from_millis(100);
                if waited == Duration::from_secs(4)
                    && let Some(jc) = &room.join_code
                {
                    println!("\nNo hay respuesta todavía. Envía este código al anfitrión:\n\n    {jc}\n\nSigo intentándolo...");
                }
            }
            let vip = room.node.config().vip(HOST_VID);
            println!("\nEn melonDS: Multiplayer > Join LAN game > conexión directa a la IP  {vip}\nÓrdenes: estado, salir.\n");
            for line in stdin_lines() {
                if line.eq_ignore_ascii_case("salir") || line.eq_ignore_ascii_case("exit") {
                    break;
                }
                if line.eq_ignore_ascii_case("estado") {
                    let s = room.node.snapshot();
                    let ping = s.rtt_ms.map(|r| format!("{r:.0} ms")).unwrap_or("—".into());
                    println!("  {} · ping {ping} · enviados {} · recibidos {}", if s.connected { "conectado" } else { "reconectando" }, s.tx, s.rx);
                    let list: Vec<String> = s.players.iter().map(|p| format!("{}:{}", p.vid, p.name)).collect();
                    println!("  jugadores: {}", list.join(", "));
                }
            }
            0
        }
        other => {
            eprintln!("orden desconocida: {other}\n\n{HELP}");
            2
        }
    }
}
