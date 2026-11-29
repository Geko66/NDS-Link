// Sin argumentos abre la interfaz gráfica (sin ventana de consola); con argumentos funciona en la consola.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod cli;
mod gui;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        if let Err(e) = gui::run() {
            show_error(&format!("No se pudo abrir la ventana de NDS Link: {e}"));
        }
        return;
    }
    attach_console();
    std::process::exit(cli::run(args));
}

#[cfg(windows)]
fn attach_console() {
    // Con el subsistema «windows» no hay consola: se usa la de la terminal desde la que se lanzó.
    // SAFETY: llamada sin punteros; si falla (no hay terminal padre), simplemente no hay salida.
    unsafe {
        windows_sys::Win32::System::Console::AttachConsole(windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_console() {}

#[cfg(windows)]
fn show_error(msg: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MessageBoxW};
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (text, title) = (wide(msg), wide("NDS Link"));
    // SAFETY: cadenas UTF-16 terminadas en 0 que viven durante la llamada.
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_ICONERROR);
    }
}

#[cfg(not(windows))]
fn show_error(msg: &str) {
    eprintln!("{msg}");
}
