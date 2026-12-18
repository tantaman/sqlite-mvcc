use crate::identity::{
    IROH_PAIR_ALPN, IROH_RAFT_ALPN, JOIN_ALPN_PREFIX, build_pair_server_tls, build_raft_client_tls,
    build_raft_server_tls, extract_ed25519_pubkey, peer_name,
};
use crate::types::{NodeId, Raft, RpcRequest, RpcResponse, TypeConfig, sha256_hex};
use anyhow::{Result, bail, ensure};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey, endpoint::presets,
};
use openraft::error::{InstallSnapshotError, NetworkError, RPCError, RaftError, Unreachable};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::BasicNode;
use rustls::pki_types::ServerName;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{Duration, timeout};
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor, TlsConnector};

const MAX_FRAME: usize = 16 * 1024 * 1024;
const RPC_TIMEOUT: Duration = Duration::from_secs(2);

pub type PairHandler = Arc<dyn Fn([u8; 32], Vec<u8>) -> Vec<u8> + Send + Sync>;

#[derive(Clone, Debug)]
pub enum TransportKind {
    DirectIp { listen: String },
    Iroh { bind_port: u16 },
}

#[derive(Clone)]
pub struct Roster {
    pub own_id: NodeId,
    pub own_cert: Vec<u8>,
    pub own_key: Vec<u8>,
    pub own_quic_seed: [u8; 32],
    pub cluster: String,
    pub cluster_hash: [u8; 32],
    pub peer_certs: BTreeMap<NodeId, Vec<u8>>,
    pub peer_quic: BTreeMap<NodeId, [u8; 32]>,
    pub peer_endpoints: BTreeMap<NodeId, String>,
    pub peer_iroh_ports: BTreeMap<NodeId, u16>,
}

impl Roster {
    pub fn iroh_port_for(&self, id: NodeId) -> u16 {
        self.peer_iroh_ports
            .get(&id)
            .copied()
            .unwrap_or_else(|| 25000 + id as u16)
    }
}

#[derive(Clone)]
pub struct NetworkState {
    pub kind: TransportKind,
    pub roster: Arc<RwLock<Roster>>,
    pub isolated: Arc<AtomicBool>,
    pub iroh_endpoint: Arc<RwLock<Option<Endpoint>>>,
    pub iroh_conns: Arc<std::sync::Mutex<BTreeMap<NodeId, iroh::endpoint::Connection>>>,
    pub pair_handler: Arc<RwLock<Option<PairHandler>>>,
}

impl NetworkState {
    pub fn new(kind: TransportKind, roster: Roster, isolated: Arc<AtomicBool>) -> Self {
        Self {
            kind,
            roster: Arc::new(RwLock::new(roster)),
            isolated,
            iroh_endpoint: Arc::new(RwLock::new(None)),
            iroh_conns: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            pair_handler: Arc::new(RwLock::new(None)),
        }
    }

    pub fn set_pair_handler(&self, handler: PairHandler) {
        *self.pair_handler.write().unwrap() = Some(handler);
    }

    pub async fn start_server(
        &self,
        raft: Raft,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        match &self.kind {
            TransportKind::DirectIp { listen } => {
                let listener = TcpListener::bind(listen).await?;
                let bound = listener.local_addr()?;
                let state = self.clone();
                let handle = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = shutdown.changed() => break,
                            res = listener.accept() => {
                                let Ok((stream, _)) = res else { break };
                                let st = state.clone();
                                let r = raft.clone();
                                tokio::spawn(async move {
                                    let _ = handle_ip_incoming(stream, st, r).await;
                                });
                            }
                        }
                    }
                });
                Ok((bound, handle))
            }
            TransportKind::Iroh { bind_port } => {
                let (seed, allow_pair) = {
                    let r = self.roster.read().unwrap();
                    (r.own_quic_seed, self.pair_handler.read().unwrap().is_some())
                };
                let mut alpns = vec![IROH_RAFT_ALPN.to_vec()];
                if allow_pair {
                    alpns.push(IROH_PAIR_ALPN.to_vec());
                }
                let addr: SocketAddr = ([127, 0, 0, 1], *bind_port).into();
                let ep = Endpoint::builder(presets::Minimal)
                    .secret_key(SecretKey::from_bytes(&seed))
                    .clear_ip_transports()
                    .bind_addr(addr)?
                    .relay_mode(RelayMode::Disabled)
                    .alpns(alpns)
                    .bind()
                    .await?;
                let bound = ep
                    .bound_sockets()
                    .into_iter()
                    .next()
                    .unwrap_or(addr);
                *self.iroh_endpoint.write().unwrap() = Some(ep.clone());
                let state = self.clone();
                let handle = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = shutdown.changed() => {
                                ep.close().await;
                                break;
                            }
                            inc = ep.accept() => {
                                let Some(incoming) = inc else { break };
                                let st = state.clone();
                                let r = raft.clone();
                                tokio::spawn(async move {
                                    let _ = handle_iroh_incoming(incoming, st, r).await;
                                });
                            }
                        }
                    }
                });
                Ok((bound, handle))
            }
        }
    }

    pub async fn send_rpc(&self, target: NodeId, req: &RpcRequest) -> Result<RpcResponse> {
        if self.isolated.load(Ordering::Relaxed) {
            bail!("node isolated");
        }
        let (own_id, own_cert, own_key, target_cert, cluster_hash, target_addr, target_quic, iroh_port) = {
            let r = self.roster.read().unwrap();
            let tc = r
                .peer_certs
                .get(&target)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown peer cert {target}"))?;
            let addr = r.peer_endpoints.get(&target).cloned();
            let q = r.peer_quic.get(&target).copied();
            (
                r.own_id,
                r.own_cert.clone(),
                r.own_key.clone(),
                tc,
                r.cluster_hash,
                addr,
                q,
                r.iroh_port_for(target),
            )
        };

        let tls_cfg = build_raft_client_tls(&own_cert, &own_key, &target_cert, &cluster_hash)?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::try_from(peer_name(target))?;

        match &self.kind {
            TransportKind::DirectIp { .. } => {
                let addr = target_addr
                    .ok_or_else(|| anyhow::anyhow!("unknown direct endpoint for peer {target}"))?;
                let tcp = timeout(RPC_TIMEOUT, TcpStream::connect(&addr)).await??;
                let mut tls = timeout(RPC_TIMEOUT, connector.connect(server_name, tcp)).await??;
                let resp = rpc_client_exchange(&mut tls, &cluster_hash, req, &self.isolated).await?;
                Ok(resp)
            }
            TransportKind::Iroh { .. } => {
                let ep = self
                    .iroh_endpoint
                    .read()
                    .unwrap()
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("iroh endpoint not started"))?;
                let pub_bytes = target_quic
                    .ok_or_else(|| anyhow::anyhow!("unknown iroh key for peer {target}"))?;
                let cached = self.iroh_conns.lock().unwrap().get(&target).cloned();
                let conn = match cached {
                    Some(c) if c.close_reason().is_none() => c,
                    _ => {
                        let peer_id = EndpointId::from_bytes(&pub_bytes)?;
                        let peer_addr = EndpointAddr::new(peer_id)
                            .with_ip_addr(SocketAddr::from(([127, 0, 0, 1], iroh_port)));
                        let c = timeout(RPC_TIMEOUT, ep.connect(peer_addr, IROH_RAFT_ALPN)).await??;
                        eprintln!("iroh connected {own_id} -> {target}");
                        self.iroh_conns.lock().unwrap().insert(target, c.clone());
                        c
                    }
                };
                struct EvictOnDrop {
                    conns: Arc<std::sync::Mutex<BTreeMap<NodeId, iroh::endpoint::Connection>>>,
                    target: NodeId,
                    armed: bool,
                }
                impl Drop for EvictOnDrop {
                    fn drop(&mut self) {
                        if self.armed {
                            self.conns.lock().unwrap().remove(&self.target);
                        }
                    }
                }
                let mut guard = EvictOnDrop {
                    conns: self.iroh_conns.clone(),
                    target,
                    armed: true,
                };
                let (send, recv) = timeout(RPC_TIMEOUT, conn.open_bi()).await??;
                let stream = BiStream { recv, send };
                let mut tls = timeout(RPC_TIMEOUT, connector.connect(server_name, stream)).await??;
                let resp = rpc_client_exchange(&mut tls, &cluster_hash, req, &self.isolated).await?;
                guard.armed = false;
                Ok(resp)
            }
        }
    }
}

struct BiStream {
    recv: iroh::endpoint::RecvStream,
    send: iroh::endpoint::SendStream,
}

impl AsyncRead for BiStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for BiStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(std::io::Error::other)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(std::io::Error::other)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(std::io::Error::other)
    }
}

async fn handle_ip_incoming(tcp: TcpStream, state: NetworkState, raft: Raft) -> Result<()> {
    if state.isolated.load(Ordering::Relaxed) {
        return Ok(());
    }
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp);
    let handshake = timeout(RPC_TIMEOUT, acceptor).await??;
    let client_alpns: Vec<Vec<u8>> = handshake
        .client_hello()
        .alpn()
        .map(|it| it.map(|a| a.to_vec()).collect())
        .unwrap_or_default();

    let (raft_tls, pair_tls, join_alpn, cluster_hash) = {
        let r = state.roster.read().unwrap();
        let rt = build_raft_server_tls(&r.own_cert, &r.own_key, &r.peer_certs, r.own_id, &r.cluster_hash)?;
        let pt = build_pair_server_tls(&r.own_cert, &r.own_key, &r.cluster)?;
        let ja = format!("{JOIN_ALPN_PREFIX}{}", sha256_hex(r.cluster.as_bytes())).into_bytes();
        (rt, pt, ja, r.cluster_hash)
    };

    if client_alpns.len() == 1 && client_alpns[0] == join_alpn {
        let handler = state.pair_handler.read().unwrap().clone();
        let Some(handler) = handler else { return Ok(()) };
        let mut tls = timeout(Duration::from_secs(5), handshake.into_stream(pair_tls)).await??;
        let certs = tls
            .get_ref()
            .1
            .peer_certificates()
            .ok_or_else(|| anyhow::anyhow!("missing client cert"))?;
        ensure!(certs.len() == 1, "expected 1 client cert");
        let remote = extract_ed25519_pubkey(certs[0].as_ref())?.to_bytes();
        let mut len_buf = [0u8; 4];
        timeout(Duration::from_secs(5), tls.read_exact(&mut len_buf)).await??;
        let len = u32::from_be_bytes(len_buf) as usize;
        ensure!(len <= 16384, "pair request too large");
        let mut body = vec![0u8; len];
        timeout(Duration::from_secs(5), tls.read_exact(&mut body)).await??;
        let reply = handler(remote, body);
        let reply_len = (reply.len() as u32).to_be_bytes();
        tls.write_all(&reply_len).await?;
        tls.write_all(&reply).await?;
        tls.shutdown().await?;
        return Ok(());
    }

    let mut tls = timeout(RPC_TIMEOUT, handshake.into_stream(raft_tls)).await??;
    rpc_server_exchange(&mut tls, &cluster_hash, &raft, &state.isolated).await
}

async fn handle_iroh_incoming(
    incoming: iroh::endpoint::Incoming,
    state: NetworkState,
    raft: Raft,
) -> Result<()> {
    if state.isolated.load(Ordering::Relaxed) {
        return Ok(());
    }
    let conn = timeout(Duration::from_secs(3), incoming).await??;
    let alpn = conn.alpn().to_vec();
    let remote_bytes = *conn.remote_id().as_bytes();

    if alpn == IROH_PAIR_ALPN {
        let handler = state.pair_handler.read().unwrap().clone();
        let Some(handler) = handler else { return Ok(()) };
        let (mut send, mut recv) = timeout(Duration::from_secs(5), conn.accept_bi()).await??;
        let body = timeout(Duration::from_secs(5), recv.read_to_end(16384)).await??;
        let reply = handler(remote_bytes, body);
        send.write_all(&reply).await?;
        send.finish()?;
        let _ = timeout(Duration::from_secs(2), send.stopped()).await;
        return Ok(());
    }

    ensure!(alpn == IROH_RAFT_ALPN, "unexpected iroh ALPN");
    let (raft_tls, cluster_hash, allowed) = {
        let r = state.roster.read().unwrap();
        let allowed = r.peer_quic.values().any(|k| k == &remote_bytes);
        let rt = build_raft_server_tls(&r.own_cert, &r.own_key, &r.peer_certs, r.own_id, &r.cluster_hash)?;
        (rt, r.cluster_hash, allowed)
    };
    ensure!(allowed, "unpinned iroh peer");

    let acceptor = TlsAcceptor::from(raft_tls);
    while let Ok((send, recv)) = conn.accept_bi().await {
        if state.isolated.load(Ordering::Relaxed) {
            break;
        }
        let acc = acceptor.clone();
        let r = raft.clone();
        let iso = state.isolated.clone();
        tokio::spawn(async move {
            let stream = BiStream { recv, send };
            if let Ok(Ok(mut tls)) = timeout(RPC_TIMEOUT, acc.accept(stream)).await {
                let _ = rpc_server_exchange(&mut tls, &cluster_hash, &r, &iso).await;
            }
        });
    }
    Ok(())
}

async fn rpc_client_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    cluster_hash: &[u8; 32],
    req: &RpcRequest,
    isolated: &AtomicBool,
) -> Result<RpcResponse> {
    if isolated.load(Ordering::Relaxed) {
        bail!("isolated");
    }
    let payload = serde_json::to_vec(req)?;
    let len = (payload.len() as u32).to_be_bytes();
    timeout(RPC_TIMEOUT, async {
        stream.write_all(cluster_hash).await?;
        stream.write_all(&len).await?;
        stream.write_all(&payload).await?;
        stream.flush().await?;
        let mut rlen = [0u8; 4];
        stream.read_exact(&mut rlen).await?;
        let n = u32::from_be_bytes(rlen) as usize;
        ensure!(n <= MAX_FRAME, "response too large");
        let mut buf = vec![0u8; n];
        stream.read_exact(&mut buf).await?;
        Ok::<Vec<u8>, anyhow::Error>(buf)
    })
    .await??
    .pipe(|buf| Ok(serde_json::from_slice(&buf)?))
}

trait Pipe: Sized {
    fn pipe<T, F: FnOnce(Self) -> T>(self, f: F) -> T {
        f(self)
    }
}
impl<T> Pipe for T {}

async fn rpc_server_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    cluster_hash: &[u8; 32],
    raft: &Raft,
    isolated: &AtomicBool,
) -> Result<()> {
    let mut hdr = [0u8; 32];
    timeout(RPC_TIMEOUT, stream.read_exact(&mut hdr)).await??;
    ensure!(&hdr == cluster_hash && !isolated.load(Ordering::Relaxed), "wrong cluster or isolated");
    let mut len_buf = [0u8; 4];
    timeout(RPC_TIMEOUT, stream.read_exact(&mut len_buf)).await??;
    let n = u32::from_be_bytes(len_buf) as usize;
    ensure!(n <= MAX_FRAME, "request too large");
    let mut buf = vec![0u8; n];
    timeout(RPC_TIMEOUT, stream.read_exact(&mut buf)).await??;
    let req: RpcRequest = serde_json::from_slice(&buf)?;
    let resp = match req {
        RpcRequest::Vote(v) => RpcResponse::Vote(raft.vote(v).await.map_err(|e| e.to_string())),
        RpcRequest::Append(a) => {
            RpcResponse::Append(raft.append_entries(a).await.map_err(|e| e.to_string()))
        }
        RpcRequest::Snapshot(s) => {
            RpcResponse::Snapshot(raft.install_snapshot(s).await.map_err(|e| e.to_string()))
        }
    };
    let out = serde_json::to_vec(&resp)?;
    let out_len = (out.len() as u32).to_be_bytes();
    timeout(RPC_TIMEOUT, async {
        stream.write_all(&out_len).await?;
        stream.write_all(&out).await?;
        stream.flush().await?;
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[derive(Clone)]
pub struct ClusterNetworkFactory {
    pub state: NetworkState,
}

pub struct ClusterNetwork {
    state: NetworkState,
    target: NodeId,
}

impl RaftNetworkFactory<TypeConfig> for ClusterNetworkFactory {
    type Network = ClusterNetwork;

    async fn new_client(&mut self, target: NodeId, _node: &BasicNode) -> Self::Network {
        ClusterNetwork {
            state: self.state.clone(),
            target,
        }
    }
}

fn net_err<E: std::error::Error>(e: impl std::fmt::Display) -> RPCError<NodeId, BasicNode, E> {
    RPCError::Unreachable(Unreachable::new(&std::io::Error::other(e.to_string())))
}

impl RaftNetwork<TypeConfig> for ClusterNetwork {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        AppendEntriesResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId>>,
    > {
        match self.state.send_rpc(self.target, &RpcRequest::Append(rpc)).await {
            Ok(RpcResponse::Append(Ok(r))) => Ok(r),
            Ok(RpcResponse::Append(Err(e))) => Err(RPCError::Network(NetworkError::new(
                &std::io::Error::other(e),
            ))),
            Ok(_) => Err(net_err("wrong rpc response")),
            Err(e) => Err(net_err(e)),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        _option: RPCOption,
    ) -> std::result::Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        match self.state.send_rpc(self.target, &RpcRequest::Snapshot(rpc)).await {
            Ok(RpcResponse::Snapshot(Ok(r))) => Ok(r),
            Ok(RpcResponse::Snapshot(Err(e))) => Err(RPCError::Network(NetworkError::new(
                &std::io::Error::other(e),
            ))),
            Ok(_) => Err(net_err("wrong rpc response")),
            Err(e) => Err(net_err(e)),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        _option: RPCOption,
    ) -> std::result::Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        match self.state.send_rpc(self.target, &RpcRequest::Vote(rpc)).await {
            Ok(RpcResponse::Vote(Ok(r))) => Ok(r),
            Ok(RpcResponse::Vote(Err(e))) => Err(RPCError::Network(NetworkError::new(
                &std::io::Error::other(e),
            ))),
            Ok(_) => Err(net_err("wrong rpc response")),
            Err(e) => Err(net_err(e)),
        }
    }
}
