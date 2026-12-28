fn main() {
    if let Err(err) = program2prompt::cli::run() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}
