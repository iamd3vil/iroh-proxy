//! A SOCKS5 proxy (CONNECT only, no authentication) whose connections leave through an exit node.
//! Domain names are resolved by the exit node, so DNS doesn't leak locally (`socks5h://` in curl).

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use anyhow::{Result, bail};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional, join},
    net::{TcpListener, TcpStream},
};

use crate::Client;

/// Accepts SOCKS5 clients on `listener` forever, connecting each through `exit`.
pub async fn serve(listener: TcpListener, exit: Arc<Client>) -> Result<()> {
    loop {
        let (tcp, _) = listener.accept().await?;
        let exit = exit.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(tcp, &exit).await {
                eprintln!("socks: {e:#}");
            }
        });
    }
}

async fn handle(mut tcp: TcpStream, exit: &Client) -> Result<()> {
    // Greeting: version 5, then the auth methods the client offers; we take "none" (0).
    let mut hello = [0; 2];
    tcp.read_exact(&mut hello).await?;
    if hello[0] != 5 {
        bail!("not a SOCKS5 client");
    }
    let mut methods = vec![0; hello[1] as usize];
    tcp.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        tcp.write_all(&[5, 0xff]).await?;
        bail!("client requires authentication");
    }
    tcp.write_all(&[5, 0]).await?;

    // Request: version, command, reserved, address type, address, port.
    let mut req = [0; 4];
    tcp.read_exact(&mut req).await?;
    let host = match req[3] {
        1 => Ipv4Addr::from(tcp.read_u32().await?).to_string(),
        4 => format!("[{}]", Ipv6Addr::from(tcp.read_u128().await?)),
        3 => {
            let mut name = vec![0; tcp.read_u8().await? as usize];
            tcp.read_exact(&mut name).await?;
            String::from_utf8(name)?
        }
        _ => {
            reply(&mut tcp, 8).await?;
            bail!("unsupported address type {}", req[3]);
        }
    };
    let dest = format!("{host}:{}", tcp.read_u16().await?);
    if req[1] != 1 {
        reply(&mut tcp, 7).await?;
        bail!("{dest}: only CONNECT is supported (command {})", req[1]);
    }
    match exit.connect_to(&dest).await {
        Ok((send, recv)) => {
            reply(&mut tcp, 0).await?;
            copy_bidirectional(&mut tcp, &mut join(recv, send)).await?;
            Ok(())
        }
        Err(e) => {
            reply(&mut tcp, 1).await?; // general failure: the exit node logs why
            Err(e)
        }
    }
}

/// A reply with status `code` and an all-zero bound address.
async fn reply(tcp: &mut TcpStream, code: u8) -> std::io::Result<()> {
    tcp.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}
