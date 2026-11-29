//! Interfaz gráfica (egui): crear o unirse a una sala con dos clics.

use eframe::egui::{self, Color32, RichText};
use ndslink::net::{self, ClientRoom, HostRoom, Options};
use ndslink::node::Snapshot;
use ndslink::protocol::HOST_VID;
use ndslink::roomcode::parse_join_code;
use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

const GREEN: Color32 = Color32::from_rgb(46, 160, 67);
const ORANGE: Color32 = Color32::from_rgb(210, 140, 20);
const RED: Color32 = Color32::from_rgb(210, 60, 50);

enum Started {
    Host(HostRoom),
    Client(ClientRoom),
}

enum Screen {
    Home,
    Starting(Receiver<Result<Started, String>>, &'static str),
    Host { room: HostRoom, punch: String, note: Option<(String, bool)> },
    Client { room: ClientRoom, since: Instant },
}

pub struct App {
    screen: Screen,
    name: String,
    code: String,
    redundancy: u8,
    port: u16,
    use_stun: bool,
    error: Option<String>,
    logs: VecDeque<String>,
}

impl App {
    fn new() -> Self {
        Self {
            screen: Screen::Home,
            name: "jugador".into(),
            code: String::new(),
            redundancy: 2,
            port: net::DEFAULT_HOST_PORT,
            use_stun: true,
            error: None,
            logs: VecDeque::new(),
        }
    }

    fn options(&self) -> Options {
        Options {
            name: self.name.clone(),
            port: self.port,
            redundancy: self.redundancy,
            stun_server: self.use_stun.then(|| ndslink::stun::DEFAULT_SERVER.to_string()),
            ..Options::default()
        }
    }

    fn start(&mut self, ctx: &egui::Context, host: bool) {
        let (tx, rx) = mpsc::channel();
        let opts = self.options();
        let code = self.code.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let res = if host {
                net::open_host(&opts).map(Started::Host)
            } else {
                net::open_client(&code, &opts).map(Started::Client)
            };
            let _ = tx.send(res);
            ctx.request_repaint();
        });
        self.error = None;
        self.logs.clear();
        self.screen = Screen::Starting(rx, if host { "Abriendo la sala…" } else { "Preparando la conexión…" });
    }

    fn pull_logs(&mut self) {
        let new = match &self.screen {
            Screen::Host { room, .. } => room.node.take_log(),
            Screen::Client { room, .. } => room.node.take_log(),
            _ => return,
        };
        for l in new {
            if self.logs.len() >= 200 {
                self.logs.pop_front();
            }
            self.logs.push_back(l);
        }
    }
}

fn ping_label(ui: &mut egui::Ui, rtt: Option<f64>) {
    match rtt {
        None => {
            ui.label("—");
        }
        Some(ms) => {
            let c = if ms < 40.0 { GREEN } else if ms < 80.0 { ORANGE } else { RED };
            ui.colored_label(c, format!("● {ms:.0} ms"));
        }
    }
}

fn copy_row(ui: &mut egui::Ui, text: &str, button: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.add(egui::Label::new(RichText::new(text).monospace().size(15.0)).selectable(true));
        if ui.button(button).clicked() {
            ui.ctx().copy_text(text.to_string());
        }
    });
}

fn players_grid(ui: &mut egui::Ui, snap: &Snapshot, host_name: Option<&str>) {
    egui::Grid::new("jugadores").striped(true).num_columns(3).show(ui, |ui| {
        ui.strong("Jugador");
        ui.strong("Nombre");
        ui.strong("Ping");
        ui.end_row();
        if let Some(n) = host_name {
            ui.label(HOST_VID.to_string());
            ui.label(format!("{n} (tú, anfitrión)"));
            ui.label("—");
            ui.end_row();
        }
        for p in &snap.players {
            ui.label(p.vid.to_string());
            let me = snap.my_vid == Some(p.vid) && !snap.is_host;
            ui.label(if me { format!("{} (tú)", p.name) } else { p.name.clone() });
            ping_label(ui, if snap.is_host { p.rtt_ms } else if me { snap.rtt_ms } else { None });
            ui.end_row();
        }
    });
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.pull_logs();
        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading(RichText::new("NDS Link").size(26.0));
            ui.label("Multijugador inalámbrico de la Nintendo DS (melonDS) entre PC de redes distintas.");
            ui.separator();
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.body(ui, &ctx));
        });
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

impl App {
    fn body(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut next: Option<Screen> = None;
        match &mut self.screen {
            Screen::Home => {
                ui.horizontal(|ui| {
                    ui.label("Tu nombre:");
                    ui.add(egui::TextEdit::singleline(&mut self.name).char_limit(32).desired_width(200.0));
                });
                ui.small("Lo verán todos los jugadores de la sala; no pongas datos personales.");
                ui.add_space(8.0);
                let mut host = false;
                let mut join = false;
                ui.group(|ui| {
                    ui.set_width(ui.available_width());
                    ui.strong("Crear una sala");
                    ui.label("Eres el anfitrión: los demás se unirán a ti.");
                    host = ui.add(egui::Button::new(RichText::new("Crear sala").size(17.0))).clicked();
                });
                ui.add_space(6.0);
                ui.group(|ui| {
                    ui.set_width(ui.available_width());
                    ui.strong("Unirse a una sala");
                    ui.add(egui::TextEdit::singleline(&mut self.code).hint_text("Pega aquí el código NDS-…").desired_width(f32::INFINITY));
                    join = ui
                        .add_enabled(!self.code.trim().is_empty(), egui::Button::new(RichText::new("Unirse").size(17.0)))
                        .clicked();
                });
                egui::CollapsingHeader::new("Opciones avanzadas").show(ui, |ui| {
                    ui.add(egui::Slider::new(&mut self.redundancy, 1..=4).text("copias de cada paquete"));
                    ui.small("Más copias = menos cortes si tu conexión pierde paquetes, a cambio de más ancho de banda.");
                    ui.horizontal(|ui| {
                        ui.label("Puerto UDP del anfitrión:");
                        ui.add(egui::DragValue::new(&mut self.port).range(1024..=65535));
                    });
                    ui.checkbox(&mut self.use_stun, "Averiguar mi IP pública (consulta STUN a stun.l.google.com)");
                });
                if let Some(e) = &self.error {
                    ui.add_space(6.0);
                    ui.colored_label(RED, e);
                }
                if host {
                    self.start(ctx, true);
                } else if join {
                    self.start(ctx, false);
                }
                return;
            }
            Screen::Starting(rx, label) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(*label);
                });
                match rx.try_recv() {
                    Ok(Ok(Started::Host(room))) => next = Some(Screen::Host { room, punch: String::new(), note: None }),
                    Ok(Ok(Started::Client(room))) => next = Some(Screen::Client { room, since: Instant::now() }),
                    Ok(Err(e)) => {
                        self.error = Some(e);
                        next = Some(Screen::Home);
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
                        self.error = Some("Error inesperado al abrir la conexión".into());
                        next = Some(Screen::Home);
                    }
                    Err(mpsc::TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(100)),
                }
            }
            Screen::Host { room, punch, note } => {
                let snap = room.node.snapshot();
                ui.colored_label(GREEN, RichText::new(format!("● Sala abierta (puerto UDP {})", snap.local_port)).strong());
                ui.add_space(6.0);
                ui.strong("1. Envía este código a tus jugadores (es la contraseña de la sala):");
                copy_row(ui, &room.code, "Copiar código");
                if !room.stun_ok {
                    ui.colored_label(ORANGE, "No se pudo averiguar tu IP pública: solo funcionará en tu red local, salvo que abras el puerto en el router.");
                }
                ui.add_space(6.0);
                ui.strong("2. En melonDS: abre el juego → Multiplayer → Host LAN game.");
                ui.add_space(8.0);
                ui.strong(format!("Jugadores conectados ({})", snap.players.len() + 1));
                players_grid(ui, &snap, Some(&self.name));
                ui.add_space(8.0);
                ui.label("¿Alguien no consigue entrar? Pega aquí su código NDSJ-…:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(punch).desired_width(320.0));
                    if ui.button("Abrir camino").clicked() {
                        *note = Some(match parse_join_code(punch) {
                            Ok(eps) => {
                                room.node.add_punch_targets(&eps);
                                punch.clear();
                                ("Abriendo camino durante 20 s; que el jugador siga intentándolo.".into(), true)
                            }
                            Err(e) => (e, false),
                        });
                    }
                });
                if let Some((msg, ok)) = note {
                    ui.colored_label(if *ok { GREEN } else { RED }, msg.as_str());
                }
                ui.add_space(8.0);
                if ui.button("Cerrar sala").clicked() {
                    next = Some(Screen::Home);
                }
            }
            Screen::Client { room, since } => {
                let snap = room.node.snapshot();
                if snap.connected {
                    ui.colored_label(GREEN, RichText::new(format!("● Conectado como jugador {}", snap.my_vid.unwrap_or(0))).strong());
                    ui.horizontal(|ui| {
                        ui.label("Ping con el anfitrión:");
                        ping_label(ui, snap.rtt_ms);
                    });
                    if snap.rtt_ms.is_some_and(|r| r > 50.0) {
                        ui.colored_label(ORANGE, "Con ping alto el modo inalámbrico de la DS puede ir lento o cortarse.");
                    }
                    ui.add_space(6.0);
                    ui.strong("En melonDS: Multiplayer → Join LAN game → conexión directa a la IP:");
                    copy_row(ui, &room.node.config().vip(HOST_VID).to_string(), "Copiar IP");
                    ui.add_space(8.0);
                    ui.strong("Jugadores en la sala");
                    players_grid(ui, &snap, None);
                } else {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Conectando con el anfitrión…");
                    });
                    if let Some(why) = &snap.rejected {
                        ui.colored_label(ORANGE, format!("Aviso: {why}."));
                    }
                    if since.elapsed() > Duration::from_secs(4)
                        && let Some(jc) = &room.join_code
                    {
                        ui.add_space(6.0);
                        ui.label("¿No conecta? Envía este código al anfitrión para que lo pegue en «Abrir camino»:");
                        copy_row(ui, jc, "Copiar");
                    }
                }
                ui.add_space(8.0);
                if ui.button("Salir de la sala").clicked() {
                    next = Some(Screen::Home);
                }
            }
        }
        if !self.logs.is_empty() {
            ui.add_space(8.0);
            egui::CollapsingHeader::new("Registro").show(ui, |ui| {
                egui::ScrollArea::vertical().max_height(140.0).stick_to_bottom(true).show(ui, |ui| {
                    for l in &self.logs {
                        ui.small(l);
                    }
                });
            });
        }
        if let Some(n) = next {
            self.screen = n; // al soltar la sala anterior, Node::drop la cierra de forma ordenada
        }
    }
}

pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("NDS Link")
            .with_inner_size([560.0, 640.0])
            .with_min_inner_size([420.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native("NDS Link", options, Box::new(|_cc| Ok(Box::new(App::new()))))
}
