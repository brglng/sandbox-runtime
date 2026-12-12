use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::num::NonZeroU16;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let Some(port) = std::env::args()
        .nth(1)
        .and_then(|arg| arg.parse::<NonZeroU16>().ok())
    else {
        eprintln!("expected an IPv4 loopback port");
        return ExitCode::FAILURE;
    };
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port.get()));
    match TcpStream::connect_timeout(&target, Duration::from_secs(5)) {
        Ok(_) => {
            println!("CONNECTED");
            ExitCode::SUCCESS
        }
        Err(error) if cfg!(windows) && error.raw_os_error() == Some(10013) => {
            // WSAEACCES is the expected WFP denial, not timeout or refusal.
            println!("BLOCKED");
            ExitCode::from(10)
        }
        Err(error) => {
            eprintln!("loopback connect failed: {error}");
            ExitCode::FAILURE
        }
    }
}
