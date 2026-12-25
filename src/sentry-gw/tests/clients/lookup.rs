//! Prints what the libc it is linked to makes of a name: addresses, or "none".

use std::net::ToSocketAddrs;

fn main() {
    let name = std::env::args().nth(1).expect("a name");
    match (name.as_str(), 80).to_socket_addrs() {
        Ok(found) => {
            let found: Vec<String> = found.map(|to| to.ip().to_string()).collect();
            println!("{}", found.join(" "));
        }
        Err(error) => {
            println!("none");
            eprintln!("{error}");
        }
    }
}
