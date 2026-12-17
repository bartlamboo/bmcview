#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

//! `bmcview` opens the window; `bmcview <verb> ...` is the command line
//! (see `bmcview::cli`). Both are built from the same parts.

use std::sync::Arc;

use bmcview::cli::{self, Exit, Globals, Options, Start};
use bmcview::i18n::{tr, tr_args};
use bmcview::{Deps, MainUi};
use bmcview_core::secrets::system_store;
use bmcview_core::tofu::PinStore;
use eframe::egui_wgpu::{self, wgpu};

#[cfg(target_os = "macos")]
mod macmenu;

struct App(MainUi);

impl eframe::App for App {
    fn ui(&mut self, ui: &mut eframe::egui::Ui, _frame: &mut eframe::Frame) {
        self.0.show(ui);
    }

    fn on_exit(&mut self) {
        // Consoles are left and images ejected, not just dropped.
        self.0.shutdown();
    }
}

/// What kind of thing would draw the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Draws {
    /// A graphics card (of whatever kind).
    Hardware,
    /// The processor: a software renderer.
    Software,
}

/// Which of the adapters that can draw into the window is used: a graphics
/// card when there is one, else a software renderer by itself. With
/// `--software`, only a software renderer. `None` when nothing fits.
fn pick_adapter(found: &[Draws], software_only: bool) -> Option<usize> {
    let first = |wanted: Draws| found.iter().position(|d| *d == wanted);
    if software_only {
        return first(Draws::Software);
    }
    first(Draws::Hardware).or_else(|| first(Draws::Software))
}

fn wgpu_options(software_only: bool) -> egui_wgpu::WgpuConfiguration {
    let mut setup = egui_wgpu::WgpuSetupCreateNew::without_display_handle();
    setup.native_adapter_selector = Some(Arc::new(move |adapters, surface| {
        // Only what can draw into this window; best kind of card first.
        let rank = |a: &wgpu::Adapter| match a.get_info().device_type {
            wgpu::DeviceType::DiscreteGpu => 0,
            wgpu::DeviceType::IntegratedGpu => 1,
            wgpu::DeviceType::VirtualGpu => 2,
            wgpu::DeviceType::Other => 3,
            wgpu::DeviceType::Cpu => 4,
        };
        let mut usable: Vec<&wgpu::Adapter> = adapters
            .iter()
            .filter(|a| surface.is_none_or(|s| a.is_surface_supported(s)))
            .collect();
        usable.sort_by_key(|a| rank(a));
        let kinds: Vec<Draws> = usable
            .iter()
            .map(|a| match a.get_info().device_type {
                wgpu::DeviceType::Cpu => Draws::Software,
                _ => Draws::Hardware,
            })
            .collect();
        match pick_adapter(&kinds, software_only) {
            Some(at) => {
                let info = usable[at].get_info();
                tracing::info!(adapter = %info.name, kind = ?info.device_type, "renderer");
                Ok(usable[at].clone())
            }
            None if software_only => Err(tr("cli.error.no-software")),
            None => Err(tr("cli.error.no-renderer")),
        }
    }));
    egui_wgpu::WgpuConfiguration {
        wgpu_setup: egui_wgpu::WgpuSetup::CreateNew(setup),
        ..Default::default()
    }
    .with_surface_config(egui_wgpu::SurfaceConfig::LOW_LATENCY)
}

fn window(deps: Deps, start: Start, globals: &Globals) -> Result<(), String> {
    let mut ui = MainUi::new(deps);
    ui.add_remote_connector(std::sync::Arc::new(bmcview_carlo::CarloConnector::new()));
    // Asks nobody while the setting is off.
    ui.check_for_updates(bmcview_core::update::Source::published());
    if let Some(url) = &start.link {
        ui.deep_link(url);
    }
    if let Some(id) = &start.connect {
        ui.connect_on_start(id);
    }
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(tr("app.name"))
            .with_icon(bmcview::app_icon())
            .with_inner_size([1100.0, 720.0])
            .with_min_inner_size([640.0, 420.0]),
        wgpu_options: wgpu_options(globals.software),
        #[cfg(target_os = "macos")]
        event_loop_builder: Some(Box::new(|builder| {
            use winit::platform::macos::EventLoopBuilderExtMacOS;
            // The menu bar is filled by the program itself.
            builder.with_default_menu(false);
        })),
        ..Default::default()
    };
    let create = move |_cc: &eframe::CreationContext<'_>| {
        #[cfg(target_os = "macos")]
        match macmenu::MacMenu::new(_cc.egui_ctx.clone()) {
            Ok(menu) => ui.set_system_menu(Box::new(menu)),
            // Without it the menus are drawn in the window, as elsewhere.
            Err(e) => tracing::warn!(error = %e, "no menu bar of the system"),
        }
        Ok(Box::new(App(ui)) as Box<dyn eframe::App>)
    };
    eframe::run_native("bmcview", options, Box::new(create)).map_err(|e| e.to_string())
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let fail = |text: String, code: i32| {
        eprintln!("{text}");
        code
    };
    let (globals, command) = match cli::parse(&args) {
        Ok(parsed) => parsed,
        Err(text) => return fail(text, cli::EXIT_USAGE),
    };
    // Help, version and the like need no file and create none.
    let early = cli::without_files(&command, &mut out, &mut err);
    if let Some(Exit::Code(code)) = early {
        return code;
    }
    let env_dir = std::env::var_os("BMCVIEW_CONFIG_DIR");
    let Some(paths) = cli::paths(&globals, env_dir.as_deref()) else {
        return fail(tr("cli.usage.home"), cli::EXIT_USAGE);
    };
    bmcview_core::logging::init(&paths.log_file());
    let local = cli::exit_code(bmcview_driver_api::ErrorKind::Local);
    let start_failed = |e: String| fail(tr_args("cli.error.start", &[("error", &e)]), local);

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => return start_failed(e.to_string()),
    };
    let pins = match PinStore::load(&paths.known_hosts_file()) {
        Ok(pins) => Arc::new(pins),
        Err(e) => return start_failed(e.to_string()),
    };
    let deps = Deps {
        paths,
        secrets: Arc::new(system_store()),
        pins,
        registry: bmcview_drivers::registry(),
        runtime: runtime.handle().clone(),
    };
    let exit = match early {
        Some(exit) => exit,
        None => {
            let options = Options::default();
            // Ctrl-C ends a held mount by ejecting it, and stops a run over
            // several BMCs before the next one.
            let cancel = options.cancel.clone();
            runtime.spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    cancel.cancel();
                }
            });
            cli::run(command, &deps, &options, &mut out, &mut err)
        }
    };
    match exit {
        Exit::Code(code) => code,
        Exit::Gui(start) => match window(deps, start, &globals) {
            Ok(()) => cli::EXIT_OK,
            Err(e) => start_failed(e),
        },
    }
}

fn main() {
    let code = run();
    if code != cli::EXIT_OK {
        std::process::exit(code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_graphics_card_is_preferred_and_software_is_the_fallback() {
        use Draws::{Hardware, Software};
        // Normal start: the card, wherever it stands in the list.
        assert_eq!(pick_adapter(&[Hardware, Software], false), Some(0));
        assert_eq!(pick_adapter(&[Software, Hardware], false), Some(1));
        // No card found: software, without being asked.
        assert_eq!(pick_adapter(&[Software], false), Some(0));
        // --software: never the card, even when it is the only one.
        assert_eq!(pick_adapter(&[Hardware, Software], true), Some(1));
        assert_eq!(pick_adapter(&[Hardware], true), None);
        assert_eq!(pick_adapter(&[], false), None);
        assert_eq!(pick_adapter(&[], true), None);
    }
}
