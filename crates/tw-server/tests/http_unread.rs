//! A binary of its own: its test frees a port for the server to take, and on macOS a
//! child that a parallel test spawns can inherit the listener and keep the port busy.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::{TcpListener, TcpStream};

use common::*;

#[test]
fn http_serves_when_nobody_reads_its_address() {
    let home = Home::fake("");
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = free.local_addr().unwrap().to_string();
    drop(free);
    let mut server = home.mcp_unread(&["--http", &addr]);

    // The port is open before the server is ready.
    wait_until("the server is ready", || {
        assert_eq!(server.child.try_wait().unwrap(), None, "the server ended");
        TcpStream::connect(&addr).is_ok() && get(&addr, "/healthz") == r#"200 {"status":"ok"}"#
    });

    assert_eq!(post(&addr, &addr, None), "200");
}
