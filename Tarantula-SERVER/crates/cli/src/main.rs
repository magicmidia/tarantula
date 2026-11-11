//! O binario `tarantula`.

use tarantula_cli::{app, io::RealIo};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("erro [internal]: não foi possível iniciar o runtime");
            std::process::exit(1);
        }
    };
    let code = runtime.block_on(app::run(
        &args,
        &app::Env::from_process(),
        &mut RealIo::default(),
    ));
    std::process::exit(code);
}
