use kameo::actor::Spawn as _;
use sequencer_executor_actor::mock::MockExecutorActor;
use sequencer_rpc_server_actor::RpcServerActor;
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};

pub const LIMIT: usize = 10 * 1024 * 1024;

pub fn call(id: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","method":"getProgramIds","id":"{id}"}}"#)
}

pub async fn post(body: String) -> String {
    assert!(body.len() <= LIMIT);
    let executor = MockExecutorActor::spawn(MockExecutorActor::new());
    let server = RpcServerActor::new("127.0.0.1:0".parse().unwrap(), executor, None)
        .await
        .unwrap();
    let addr = server.addr();
    tokio::task::spawn_blocking(move || {
        let mut socket = TcpStream::connect(addr).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(socket, "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        let (headers, json) = reply.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 200"), "{headers}");
        assert!(headers.to_lowercase().contains(&format!("content-length: {}",json.len())));
        println!("request {} bytes, response {} bytes, starts with {:.100}", body.len(), json.len(), json);
        json.to_owned()
    }).await.unwrap()
}
