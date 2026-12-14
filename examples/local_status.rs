//! Read one local status without initialising an Aamio client.
fn main() {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next()) {
        (Some(home), None) if !home.is_empty() => println!("{}", aamio::local_status::read(home)),
        _ => {
            eprintln!("Usage: local_status HOME");
            std::process::exit(2);
        }
    }
}
