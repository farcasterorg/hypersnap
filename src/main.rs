use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use informalsystems_malachitebft_metrics::{Metrics, SharedRegistry};
use libp2p::PeerId;
use snapchain::connectors::fname::FnameRequest;
use snapchain::connectors::onchain_events::{ChainClients, OnchainEventsRequest};
use snapchain::consensus::consensus::SystemMessage;
use snapchain::core::types::SnapchainValidatorContext;
use snapchain::hyper as snapchain_hyper;
use snapchain::mempool::block_receiver::BlockReceiver;
use snapchain::mempool::l1_gate::GossipL1Gate;
use snapchain::mempool::l1_validator::L1Validator;
use snapchain::mempool::mempool::{Mempool, MempoolRequest, ReadNodeMempool};
use snapchain::mempool::routing;
use snapchain::network::admin_server::MyAdminService;
use snapchain::network::gossip::{GossipEvent, SnapchainGossip};
use snapchain::network::http_server::HubHttpServiceImpl;
use snapchain::network::replication::{self, ReplicationServer, Replicator};
use snapchain::network::server::MyHubService;
use snapchain::node::snapchain_node::SnapchainNode;
use snapchain::node::snapchain_read_node::SnapchainReadNode;
use snapchain::proto::admin_service_server::AdminServiceServer;
use snapchain::proto::hub_service_server::HubServiceServer;
use snapchain::proto::replication_service_server::ReplicationServiceServer;
use snapchain::storage::db::snapshot::{
    download_snapshots, has_pending_snapshot_restore, needs_snapshot_restore, BootstrapMethod,
};
use snapchain::storage::db::RocksDB;
use snapchain::storage::store::block_engine::BlockStores;
use snapchain::storage::store::engine::{PostCommitMessage, Senders};
use snapchain::storage::store::node_local_state::{self, LocalStateStore};
use snapchain::storage::store::stores::Stores;
use snapchain::utils::statsd_wrapper::StatsdClientWrapper;
use snapchain_hyper::CAPABILITY_HYPER;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::future::Future;
use std::net::SocketAddr;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::{fs, net};
use tokio::net::TcpListener;
use tokio::select;
use tokio::signal::ctrl_c;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_cron_scheduler::JobScheduler;
use tonic::transport::Server;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

const VERSION: Option<&str> = option_env!("CARGO_PKG_VERSION");

async fn start_servers(
    app_config: &snapchain::cfg::Config,
    gossip_tx: mpsc::Sender<GossipEvent<SnapchainValidatorContext>>,
    local_peer_id: PeerId,
    mempool_tx: mpsc::Sender<MempoolRequest>,
    shutdown_tx: mpsc::Sender<()>,
    onchain_events_request_tx: broadcast::Sender<OnchainEventsRequest>,
    fname_request_tx: broadcast::Sender<FnameRequest>,
    statsd_client: StatsdClientWrapper,
    shard_stores: HashMap<u32, Stores>,
    shard_senders: HashMap<u32, Senders>,
    block_stores: BlockStores,
    l1_validator: Arc<L1Validator>,
    replicator: Option<Arc<replication::replicator::Replicator>>,
    local_state_store: LocalStateStore,
    api_handler: Option<snapchain::api::ApiHttpHandler>,
    api_system_search_indexer: Option<Arc<snapchain::api::SearchIndexer>>,
) -> snapchain::network::info_stats::InfoStatsTask {
    let grpc_addr = app_config.rpc_address.clone();
    let grpc_socket_addr: SocketAddr = grpc_addr.parse().unwrap();

    let admin_service = MyAdminService::new(
        app_config.admin_rpc_auth.clone(),
        mempool_tx.clone(),
        onchain_events_request_tx,
        fname_request_tx,
        shard_stores.clone(),
        block_stores.clone(),
        app_config.snapshot.clone(),
        app_config.fc_network,
        statsd_client.clone(),
        local_state_store,
    );

    // Build hyper shadow stores for API queries (includes pruned messages)
    let hyper_shard_stores: HashMap<u32, _> = shard_stores
        .iter()
        .map(|(&id, s)| {
            (
                id,
                s.with_state_context(snapchain::hyper::StateContext::Hyper),
            )
        })
        .collect();

    // Spawn hyper backfill to populate shadow stores from historical blocks,
    // then reconcile them against the legacy stores for anything replay missed.
    {
        let backfill_db = block_stores.db.clone();
        let backfill_shard_stores = shard_stores.clone();
        let backfill_hyper_stores = hyper_shard_stores.clone();
        // The notifications index walks the hyper stores, so it starts once
        // they're filled; reconciliation writes them without events.
        let notifications_index = api_handler
            .as_ref()
            .and_then(|h| h.notifications_index())
            .filter(|i| !i.is_complete());
        tokio::spawn(async move {
            snapchain::hyper::backfill::run_hyper_backfill(
                &backfill_db,
                &backfill_shard_stores,
                &backfill_hyper_stores,
            )
            .await;
            let cast_hash = snapchain::api::cast_hash_index::CastHashIndexer::new(
                snapchain::api::config::FeatureConfig {
                    enabled: true,
                    ..Default::default()
                },
                backfill_db.clone(),
            );
            let reconcile = tokio::task::spawn_blocking(move || {
                snapchain::hyper::reconcile::run_hyper_reconcile(
                    &backfill_db,
                    &backfill_shard_stores,
                    &backfill_hyper_stores,
                    &cast_hash,
                );
            });
            if let Err(e) = reconcile.await {
                warn!(error = %e, "Hyper reconciliation task failed");
            }
            if let Some(index) = notifications_index {
                let walk = tokio::task::spawn_blocking(move || index.backfill()).await;
                match walk {
                    Ok(Ok(())) => {}
                    // Resumes from its checkpoints on the next start.
                    Ok(Err(e)) => warn!(error = %e, "Notifications index walk stopped"),
                    Err(e) => warn!(error = %e, "Notifications index walk task failed"),
                }
            }
        });
    }

    let fname_lookup: Option<Arc<dyn snapchain::connectors::fname::FnameTransferLookup>> =
        if !app_config.fnames.disable && !app_config.fnames.url.is_empty() {
            Some(Arc::new(
                snapchain::connectors::fname::HttpFnameTransferLookup::new(
                    app_config.fnames.url.clone(),
                ),
            ))
        } else {
            None
        };

    // Validator public keys (hex) used to classify peers in the mesh view by
    // deriving each validator's PeerId — the latest set per shard, unioned
    // (same source as the diagnostics gate, so the two stay consistent).
    let validator_hex_keys: Vec<String> = app_config.consensus.latest_validator_public_keys();

    let mut service = MyHubService::new(
        app_config.rpc_auth.clone(),
        app_config.admin_rpc_auth.clone(),
        validator_hex_keys.clone(),
        block_stores.clone(),
        shard_stores.clone(),
        hyper_shard_stores.clone(),
        shard_senders,
        statsd_client.clone(),
        app_config.consensus.num_shards,
        app_config.fc_network,
        Box::new(routing::ShardRouter {}),
        mempool_tx.clone(),
        gossip_tx.clone(),
        l1_validator.clone(),
        VERSION.unwrap_or("unknown").to_string(),
        local_peer_id.to_string(),
        fname_lookup.clone(),
        app_config.mesh.clone(),
    );
    let info_stats_task =
        service.start_info_stats(Duration::from_secs(app_config.info_stats_refresh_secs));
    let service = Arc::new(service);

    // Create a separate API service backed by hyper (un-pruned) stores.
    // This ensures API consumers see full message history without pruning.
    let api_service = Arc::new(MyHubService::new(
        app_config.rpc_auth.clone(),
        app_config.admin_rpc_auth.clone(),
        validator_hex_keys,
        block_stores.clone(),
        hyper_shard_stores,
        HashMap::new(), // no shadow stores needed for the API service
        HashMap::new(), // API service is read-only, no shard senders
        statsd_client.clone(),
        app_config.consensus.num_shards,
        app_config.fc_network,
        Box::new(routing::ShardRouter {}),
        mempool_tx.clone(),
        gossip_tx.clone(),
        l1_validator,
        VERSION.unwrap_or("unknown").to_string(),
        local_peer_id.to_string(),
        fname_lookup,
        app_config.mesh.clone(),
    ));

    // Wire late-bound API handlers that depend on the hub service
    if let Some(ref handler) = api_handler {
        if app_config.api.conversations.enabled {
            let conv = Arc::new(snapchain::api::ConversationService::new(
                app_config.api.conversations.clone(),
                api_service.clone(),
            ));
            handler.set_conversations(conv);
        }
        if app_config.api.feeds.enabled {
            let social_graph = handler.social_graph_indexer();
            let metrics = handler.metrics_indexer();
            let feeds = Arc::new(snapchain::api::FeedService::new(
                app_config.api.feeds.clone(),
                social_graph,
                metrics,
                api_service.clone(),
            ));
            feeds.warm_trending();
            handler.set_feeds(feeds.clone());
            handler.set_channel_feeds(feeds);
        }
        if let Some(ref search) = api_system_search_indexer {
            handler.set_search(search.clone());
        }
        // Wire user hydrator for populating User objects in API responses
        let social_graph_for_hydrator = handler.social_graph_indexer();
        let hydrator = Arc::new(snapchain::api::HubUserHydrator::new(
            api_service.clone(),
            social_graph_for_hydrator,
        ));
        // Hold a CustodyAddressLookup view of the hydrator before erasing
        // it as `dyn UserHydrator`, so the webhook auth verifier can reuse
        // the same hub-service-backed lookup path.
        let custody_lookup: Arc<dyn snapchain::api::webhooks::CustodyAddressLookup> =
            hydrator.clone();
        handler.set_user_hydrator(hydrator);

        // Wire hub query handler for direct hub data access (cast lookup, reactions, etc.)
        handler.set_hub_query(api_service.clone());

        // Build one shared auth verifier for every custody-signed
        // management endpoint (webhooks + mini app registration).
        // Clones share the same nonce LRU, so a nonce used for
        // webhook.create can't be replayed as app.create.
        let shared_auth = if app_config.api.webhooks.enabled || app_config.api.notifications.enabled
        {
            Some(snapchain::api::webhooks::WebhookAuthVerifier::new(
                custody_lookup.clone(),
                app_config.api.webhooks.signed_at_window_secs,
            ))
        } else {
            None
        };

        // Optional: webhook management API.
        if app_config.api.webhooks.enabled {
            let store = Arc::new(snapchain::api::webhooks::WebhookStore::new(
                block_stores.db.clone(),
            ));
            let webhook_handler = snapchain::api::webhooks::WebhookManagementHandler::new(
                app_config.api.webhooks.clone(),
                store,
                shared_auth.clone().expect("shared_auth built above"),
            );
            handler.set_webhooks(webhook_handler);
        }

        // Optional: mini app registration management API. The stores
        // were stashed on the handler by `api::initialize`; the helper
        // reads them and installs the management handler.
        if app_config.api.notifications.enabled {
            if let Some(ref auth) = shared_auth {
                handler
                    .install_notification_apps(app_config.api.notifications.clone(), auth.clone());
            }
        }
    }

    let replication_service = if let Some(replicator) = replicator {
        let service = ReplicationServiceServer::new(ReplicationServer::new(
            replicator,
            block_stores.clone(),
            statsd_client.clone(),
        ));
        Some(service)
    } else {
        None
    };

    let grpc_service = service.clone();
    let grpc_shutdown_tx = shutdown_tx.clone();

    tokio::spawn(async move {
        grpc_service.wait_for_info_stats().await;
        info!(grpc_addr = grpc_addr, "GrpcService listening",);
        let mut server = Server::builder().add_service(HubServiceServer::from_arc(grpc_service));

        if admin_service.enabled() {
            let admin_service = AdminServiceServer::new(admin_service);
            server = server.add_service(admin_service);
        }

        if let Some(replication_service) = replication_service {
            server = server.add_service(replication_service);
        }

        let resp = server.serve(grpc_socket_addr).await;

        let msg = "grpc server stopped";
        match resp {
            Ok(()) => error!(msg),
            Err(e) => error!(error = ?e, "{}", msg),
        }

        grpc_shutdown_tx.send(()).await.ok();
    });

    let http_addr = app_config.http_address.clone();
    let http_socket_addr: SocketAddr = http_addr.parse().unwrap();

    let http_shutdown_tx = shutdown_tx.clone();
    let http_server_config = app_config.http_server.clone();
    // Built once and shared across all connections — maps peers to human-readable
    // names for the mesh JSON / UI.
    let mesh_nodes = Arc::new(snapchain::network::mesh::nodes::NodeRegistry::from_config(
        &app_config.mesh,
    ));
    info!(
        known_nodes = mesh_nodes.len(),
        "Mesh known-node registry loaded"
    );
    tokio::spawn(async move {
        service.wait_for_info_stats().await;
        let listener = TcpListener::bind(http_socket_addr).await.unwrap();
        info!(http_addr = http_addr, "HttpService listening",);

        let http_service = HubHttpServiceImpl {
            service: service.clone(),
        };
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let io = TokioIo::new(stream);
                    let http_server_config = http_server_config.clone();
                    let service_clone = http_service.clone();
                    let api = api_handler.clone();
                    let nodes = mesh_nodes.clone();
                    tokio::spawn(async move {
                        let mut router =
                            snapchain::network::http_server::Router::new(service_clone, nodes);
                        if let Some(handler) = api {
                            router = router.with_api_handler(handler);
                        }
                        if let Err(err) = http1::Builder::new()
                            .serve_connection(
                                io,
                                service_fn(|r| router.handle(r, &http_server_config)),
                            )
                            .await
                        {
                            error!("Error serving connection: {}", err);
                        }
                    });
                }
                Err(e) => {
                    error!("Error accepting connection: {}", e);
                    break;
                }
            }
        }

        http_shutdown_tx.send(()).await.ok();
    });
    info_stats_task
}

async fn schedule_background_jobs(
    app_config: &snapchain::cfg::Config,
    shard_stores: HashMap<u32, Stores>,
    block_stores: BlockStores,
    sync_complete_rx: watch::Receiver<bool>,
    statsd_client: StatsdClientWrapper,
) {
    let sched = JobScheduler::new().await.unwrap();
    let mut jobs = vec![];
    if app_config.is_read_node() {
        if let Some(block_retention) = app_config.pruning.block_retention {
            let schedule = "0 0 10 * * *"; // 10am UTC every day
            let job = snapchain::jobs::block_pruning::block_pruning_job(
                schedule,
                block_retention,
                block_stores.clone(),
                shard_stores.clone(),
                sync_complete_rx,
            )
            .unwrap();
            jobs.push(job);
        }
    }

    let event_pruning_schedule = app_config
        .pruning
        .event_pruning_schedule
        .as_deref()
        .unwrap_or("0 0 0 * * *"); // default: midnight UTC every day
    let event_pruning_job = snapchain::jobs::event_pruning::event_pruning_job(
        event_pruning_schedule,
        app_config.pruning.event_retention,
        shard_stores.clone(),
    )
    .unwrap_or_else(|e| {
        panic!(
            "invalid pruning.event_pruning_schedule {:?} (expected 6-field cron 'sec min hour day month dow'): {:?}",
            event_pruning_schedule, e
        )
    });
    jobs.push(event_pruning_job);

    if app_config.snapshot.snapshot_upload_enabled() {
        let snapshot_upload_job = snapchain::jobs::snapshot_upload::snapshot_upload_job(
            "0 0 5 * * *", // 5 AM UTC every day
            app_config.snapshot.clone(),
            app_config.fc_network,
            block_stores.clone(),
            shard_stores.clone(),
            statsd_client,
        )
        .unwrap();
        jobs.push(snapshot_upload_job);
    }

    for job in jobs {
        sched.add(job).await.unwrap();
    }

    sched.start().await.unwrap();
}

fn is_dir_empty(path: &str) -> std::io::Result<bool> {
    let mut entries = fs::read_dir(path)?;
    Ok(entries.next().is_none())
}

/// Set once shutdown has started, so critical tasks that stop as part of it (gossip returns
/// after closing its connections) are not reported as failures.
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

/// Spawns a task the node cannot run without. If it ever returns or panics, the node exits
/// with an error so its supervisor restarts it, rather than running on without it.
fn spawn_critical<F>(name: &'static str, task: F, system_tx: mpsc::Sender<SystemMessage>)
where
    F: Future<Output = ()> + Send + 'static,
{
    let handle = tokio::spawn(task);
    tokio::spawn(async move {
        let result = handle.await;
        if SHUTTING_DOWN.load(Ordering::SeqCst) {
            info!("{} task stopped for shutdown", name);
            return;
        }
        let reason = match result {
            Ok(()) => format!("{} task exited", name),
            Err(err) => format!("{} task failed: {}", name, err),
        };
        if let Err(err) = system_tx.send(SystemMessage::ExitWithError(reason)).await {
            error!("Could not request exit after {} task ended: {}", name, err);
            process::exit(1);
        }
    });
}

fn create_replicator(
    app_config: &snapchain::cfg::Config,
    shard_stores: HashMap<u32, Stores>,
    statsd_client: StatsdClientWrapper,
) -> Result<Arc<replication::Replicator>, Box<dyn Error>> {
    let soft_limit = Replicator::ensure_ulimit();
    if soft_limit < Replicator::ULIMIT_MIN {
        error!("The current file descriptor limit ({}) is too low to start the replicator. Replicator will be disabled", soft_limit);
        return Err(format!("File descriptor limit too low: {}", soft_limit).into());
    }

    if soft_limit < Replicator::ULIMIT_RECOMMENDED {
        warn!("The current file descriptor limit ({}) is too low. Please set it to at > {} to ensure stable operation of the replicator", soft_limit, Replicator::ULIMIT_RECOMMENDED);
    }

    info!(
        "Starting replicator with file descriptor limit: {}",
        soft_limit
    );

    let replication_stores = Arc::new(replication::ReplicationStores::new(
        shard_stores,
        statsd_client.clone(),
        app_config.fc_network.clone(),
    ));
    let replicator = replication::Replicator::new_with_options(
        replication_stores,
        statsd_client,
        replication::ReplicatorSnapshotOptions {
            interval: app_config.replication.snapshot_interval,
            max_age: app_config.replication.snapshot_max_age,
            obsolete_sst_budget_bytes: app_config.replication.snapshot_obsolete_sst_budget_bytes,
        },
    );

    Ok(Arc::new(replicator))
}
/// How long shutdown waits for the API indexing system to stop.
const API_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
/// How long the runtime waits for blocking-pool work after `run` returns.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

fn main() -> Result<(), Box<dyn Error>> {
    // Initialize rustls before any HTTPS or gRPC.
    rustls::crypto::CryptoProvider::install_default(rustls::crypto::ring::default_provider())
        .expect("Failed to install rustls crypto provider");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(run());
    // The hyper reconcile and the API backfills run on the blocking pool for hours with
    // no cancellation point, and dropping a runtime waits for blocking tasks. Bound the
    // wait so a SIGTERM finishes inside the supervisor's grace period (docker: 10s)
    // instead of ending in SIGKILL.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    result
}

/// Resolves on Ctrl-C (SIGINT) or SIGTERM and names the signal. Docker and most
/// process supervisors stop a node with SIGTERM.
async fn shutdown_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => select! {
                _ = ctrl_c() => "SIGINT",
                _ = sigterm.recv() => "SIGTERM",
            },
            Err(e) => {
                warn!(error = %e, "Could not install a SIGTERM handler; only Ctrl-C shuts down cleanly");
                let _ = ctrl_c().await;
                "SIGINT"
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c().await;
        "SIGINT"
    }
}

/// Has the gossip task close every peer connection before the process exits. Without
/// it each peer holds a dead connection until its QUIC idle timeout, and a node that
/// restarts inside that window never receives the peers' gossip subscriptions.
async fn close_gossip_connections(
    gossip_tx: &mpsc::Sender<GossipEvent<SnapchainValidatorContext>>,
) {
    SHUTTING_DOWN.store(true, Ordering::SeqCst);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    if gossip_tx.send(GossipEvent::Shutdown(done_tx)).await.is_ok() {
        // The gossip task bounds its own wait; this only guards a stalled task.
        let _ = tokio::time::timeout(
            snapchain::network::gossip::SHUTDOWN_CLOSE_TIMEOUT + Duration::from_secs(1),
            done_rx,
        )
        .await;
    }
}

async fn shut_down_api(api: snapchain::api::ApiSystem) {
    if tokio::time::timeout(API_SHUTDOWN_TIMEOUT, api.shutdown())
        .await
        .is_err()
    {
        warn!("API indexing system did not stop in time");
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();

    let app_config = match snapchain::cfg::load_and_merge_config(args) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("Error: {}", e);
            process::exit(1);
        }
    };

    app_config
        .consensus
        .native_registration
        .validate(
            app_config.consensus.num_shards,
            &app_config.gossip.topic_cutovers,
            &app_config.consensus.get_validator_set_config(0),
        )
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info"))
        .add_directive("tantivy=warn".parse().unwrap());
    match app_config.log_format.as_str() {
        "text" => tracing_subscriber::fmt().with_env_filter(env_filter).init(),
        "json" => tracing_subscriber::fmt()
            .json()
            .with_env_filter(env_filter)
            .init(),
        _ => {
            return Err(format!("Invalid log format: {}", app_config.log_format).into());
        }
    }

    if app_config.statsd.prefix == "" {
        // TODO: consider removing this check
        return Err("statsd prefix must be specified in config".into());
    }

    let (statsd_host, statsd_port) = match app_config.statsd.addr.split_once(':') {
        Some((host, port)) => {
            if host.is_empty() || port.is_empty() {
                return Err("statsd address must be in the format host:port".into());
            }
            Ok((host.to_string(), port.parse::<u16>()?))
        }
        None => Err(format!(
            "invalid statsd address: {}",
            app_config.statsd.addr
        )),
    }?;

    // Deploy scripts run `snapchain --check-config` between rewriting config.toml
    // (fc config pull) and restarting the node, so a bad config fails here — before
    // the running node is stopped — rather than as a crash loop after. Placed after
    // the log_format and statsd checks so everything main() itself validates
    // pure-config (no side effects) is covered; --clear-db stays behind the gate,
    // since a validation run must never touch the database. Note the gate is
    // otherwise loader-deep only — values that panic later in startup (e.g. a
    // malformed consensus.private_key) are not exercised here.
    if app_config.check_config {
        println!("config OK");
        return Ok(());
    }

    if app_config.clear_db {
        let db_dir = format!("{}", app_config.rocksdb_dir);
        if std::path::Path::new(&db_dir).exists() {
            let remove_result = std::fs::remove_dir_all(db_dir.clone());
            if let Err(e) = remove_result {
                error!("Failed to clear db at {:?}: {}", db_dir, e);
            }
            let create_result = std::fs::create_dir_all(db_dir.clone());
            if let Err(e) = create_result {
                error!("Failed to create db dir at {:?}: {}", db_dir, e);
            }
            warn!("Cleared db at {:?}", db_dir);
        } else {
            warn!("No db to clear at {:?}", db_dir);
        }
    }

    // Resolving the statsd host can fail transiently at boot, e.g. when the metrics
    // container hasn't registered with the DNS resolver yet. Retry for a bounded
    // window, then carry on without metrics: a metrics sink must never keep the node
    // from starting.
    const STATSD_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
    const STATSD_RESOLVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

    let deadline = tokio::time::Instant::now() + STATSD_RESOLVE_TIMEOUT;
    let mut statsd_sink = None;
    loop {
        let socket = net::UdpSocket::bind("0.0.0.0:0").unwrap();
        match cadence::UdpMetricSink::from((statsd_host.as_str(), statsd_port), socket) {
            Ok(sink) => {
                statsd_sink = Some(sink);
                break;
            }
            Err(e) if tokio::time::Instant::now() < deadline => {
                warn!(
                    addr = app_config.statsd.addr,
                    error = e.to_string(),
                    "Failed to resolve statsd address, retrying"
                );
                tokio::time::sleep(STATSD_RESOLVE_INTERVAL).await;
            }
            Err(e) => {
                error!(
                    addr = app_config.statsd.addr,
                    error = e.to_string(),
                    "Failed to resolve statsd address, continuing without metrics"
                );
                break;
            }
        }
    }

    let statsd_client = match statsd_sink {
        Some(sink) => {
            cadence::StatsdClient::builder(app_config.statsd.prefix.as_str(), sink).build()
        }
        None => cadence::StatsdClient::builder(
            app_config.statsd.prefix.as_str(),
            cadence::NopMetricSink,
        )
        .build(),
    };
    let statsd_client = StatsdClientWrapper::new(statsd_client, app_config.statsd.use_tags);

    let mut snapshot_shards = app_config.consensus.shard_ids.clone();
    snapshot_shards.push(0);
    let pending_restore = has_pending_snapshot_restore(&app_config.rocksdb_dir)
        .expect("unable to inspect snapshot restore state");
    if pending_restore
        && !app_config.snapshot.load_db_from_snapshot
        && !app_config.snapshot.force_load_db_from_snapshot
    {
        panic!("snapshot restore is unfinished; enable snapshot loading to resume before starting the node");
    }
    let restore_snapshots = pending_restore
        || app_config.snapshot.force_load_db_from_snapshot
        || (app_config.snapshot.bootstrap_method == BootstrapMethod::Snapshot
            && app_config.snapshot.load_db_from_snapshot
            && needs_snapshot_restore(&app_config.rocksdb_dir, &snapshot_shards)
                .expect("unable to check snapshot shard databases"));
    if restore_snapshots {
        info!(pending_restore, "Loading snapshot databases");
        // Before shard-0 is replaced, so no interrupted restore can keep it.
        snapchain::api::SearchIndexer::discard_for_restore(
            &app_config.api.search,
            std::path::Path::new(&app_config.rocksdb_dir),
        )
        .expect("unable to remove the search index before a snapshot restore");
        download_snapshots(
            app_config.fc_network,
            &app_config.snapshot,
            app_config.rocksdb_dir.clone(),
            snapshot_shards,
        )
        .await
        .expect("snapshot restore failed; restart to resume unfinished shards");
    } else if app_config.snapshot.bootstrap_method == BootstrapMethod::Replicate
        && (!fs::exists(&app_config.rocksdb_dir).unwrap()
            || is_dir_empty(&app_config.rocksdb_dir).unwrap())
    {
        use snapchain::bootstrap::replication::service::{ReplicatorBootstrap, WorkUnitResponse};
        use tokio::time::{sleep, Duration};

        info!("Starting node with replication bootstrap");
        let replicator = ReplicatorBootstrap::new(statsd_client.clone(), &app_config);

        match replicator.bootstrap_using_replication().await {
            Ok(r) => {
                // Check for the specific success response
                if r == WorkUnitResponse::Finished {
                    info!(
                        "Bootstrap using replication was successful. Will start snapchain now..."
                    );
                    // Sleep for 5 seconds to allow any pending logs to be flushed and the gossip to shutdown and free the port
                    sleep(Duration::from_secs(5)).await;
                } else {
                    error!(
                        "Replication bootstrap stopped with status: {:?}. Exiting.",
                        r
                    );
                    process::exit(1);
                }
            }
            Err(e) => {
                error!("Replication bootstrap failed:\n{}\nPlease check your network connection and restart to resume.", e);
                process::exit(1);
            }
        }
    }

    let keypair = app_config.consensus.keypair().clone();
    let read_node = app_config.is_read_node();

    let (system_tx, mut system_rx) = mpsc::channel::<SystemMessage>(16384);
    let (mempool_tx, mempool_rx) = mpsc::channel(app_config.mempool.queue_size as usize);

    let node_capabilities = if app_config.hyper.enabled {
        vec![CAPABILITY_HYPER.to_string()]
    } else {
        vec![]
    };

    let mut gossip_config = app_config.gossip.clone();
    if gossip_config.discovery.cache_path.as_os_str().is_empty() {
        gossip_config.discovery.cache_path = std::path::Path::new(&app_config.rocksdb_dir).join(
            format!("discovered-peers-{}.json", app_config.fc_network as i32),
        );
    }
    let gossip_result = SnapchainGossip::create(
        keypair.clone(),
        &gossip_config,
        Some(system_tx.clone()),
        read_node,
        app_config.fc_network,
        statsd_client.clone(),
        node_capabilities,
    )
    .await;

    if let Err(e) = gossip_result {
        error!(error = ?e, "Failed to create SnapchainGossip");
        return Ok(());
    }

    let mut gossip = gossip_result?;
    gossip
        .set_topic_routing_shards(app_config.consensus.num_shards)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    // Validator PeerIds permitted to query the mesh-diagnostics behaviour;
    // the gossip responder answers only these peers (fail-closed otherwise).
    let validator_peers: HashSet<_> = snapchain::network::mesh::view::build_validator_peer_ids(
        app_config.consensus.latest_validator_public_keys().iter(),
    )
    .into_keys()
    .collect();
    gossip.set_validator_peers(validator_peers);
    let local_peer_id = gossip.swarm.local_peer_id().clone();
    let read_or_validator = if read_node { "read" } else { "validator" };
    info!(
        "Starting Snapchain {} node with public key: {} ({})",
        read_or_validator,
        hex::encode(keypair.public().to_bytes()),
        local_peer_id.to_string()
    );

    let gossip_tx = gossip.tx.clone();
    // Grab a handle to the per-peer gossip metrics before the gossip value is
    // moved into the spawned task, so we can register the counters into the
    // shared Prometheus registry below.
    let gossip_metrics = gossip.metrics();

    // Spawn the libp2p Swarm event loop now, ahead of SnapchainNode::create().
    // Driving it in parallel with shard DB init lets QUIC keep-alives and
    // gossipsub control messages flow during the heavy boot window, instead
    // of being deferred until after all RocksDB stores are open.
    spawn_critical(
        "Gossip",
        async move {
            info!("Starting gossip");
            gossip.start().await;
        },
        system_tx.clone(),
    );

    let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);

    let registry = SharedRegistry::global();
    // Use the new non-global metrics registry when we upgrade to newer version of malachite
    let _ = Metrics::register(registry);
    // Register per-peer gossip counters alongside the consensus metrics.
    gossip_metrics.register(registry);
    let (messages_request_tx, messages_request_rx) = mpsc::channel(100);

    let chains_clients = ChainClients::new(&app_config);

    let (sync_complete_tx, sync_complete_rx) = watch::channel(false);

    let (onchain_events_request_tx, onchain_events_request_rx) = broadcast::channel(100);
    let (fname_request_tx, fname_request_rx) = broadcast::channel(100);

    let shared_block_cache = rocksdb::Cache::new_lru_cache(512 * 1024 * 1024);
    let global_db = RocksDB::open_global_db_with_cache(
        &app_config.rocksdb_dir,
        Some(shared_block_cache.clone()),
    );
    let local_state_store = LocalStateStore::new(global_db);

    if read_node {
        // Setup post-commit channel if replication is enabled
        let (engine_post_commit_tx, engine_post_commit_rx) = if app_config.replication.enable {
            // TODO: consider increasing the buffer size to prevent blocking across multiple shards
            let (tx, rx) = mpsc::channel::<PostCommitMessage>(1);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let node = SnapchainReadNode::create(
            keypair.clone(),
            app_config.consensus.clone(),
            local_peer_id,
            gossip_tx.clone(),
            system_tx.clone(),
            app_config.rocksdb_dir.clone(),
            statsd_client.clone(),
            app_config.fc_network,
            registry,
            engine_post_commit_tx,
            Some(shared_block_cache.clone()),
        )
        .await;

        schedule_background_jobs(
            &app_config,
            node.shard_stores.clone(),
            node.block_stores.clone(),
            sync_complete_rx,
            statsd_client.clone(),
        )
        .await;

        let mut mempool = ReadNodeMempool::new(
            mempool_rx,
            app_config.consensus.num_shards,
            node.shard_stores.clone(),
            node.block_stores.clone(),
            gossip_tx.clone(),
            statsd_client.clone(),
            app_config.fc_network,
        );
        spawn_critical(
            "Mempool",
            async move { mempool.run().await },
            system_tx.clone(),
        );

        // Setup replication if enabled
        let replicator: Option<Arc<replication::Replicator>> = if app_config.replication.enable {
            let replicator = create_replicator(
                &app_config,
                node.shard_stores.clone(),
                statsd_client.clone(),
            );

            match replicator {
                Ok(replicator) => {
                    let spawned_replicator = replicator.clone();
                    tokio::spawn(async move {
                        replication::replicator::run(
                            spawned_replicator,
                            engine_post_commit_rx.unwrap(),
                        )
                        .await;
                    });
                    Some(replicator)
                }
                Err(e) => {
                    error!("Could not create replicator: {}", e);
                    None
                }
            }
        } else {
            None
        };

        // Build hyper stores for API search backfill (includes pruned messages)
        let api_hyper_stores: HashMap<u32, _> = node
            .shard_stores
            .iter()
            .map(|(&id, s)| {
                (
                    id,
                    s.with_state_context(snapchain::hyper::StateContext::Hyper),
                )
            })
            .collect();

        // Initialize API indexing system if enabled
        let api_system = {
            let hub_event_senders: Vec<(u32, broadcast::Sender<snapchain::proto::HubEvent>)> = node
                .shard_senders
                .iter()
                .map(|(shard_id, senders)| (*shard_id, senders.events_tx.clone()))
                .collect();
            let api_chain_client: Option<Arc<dyn snapchain::connectors::onchain_events::ChainAPI>> =
                if !app_config.l1_rpc_url.is_empty() {
                    snapchain::connectors::onchain_events::RealL1Client::new(
                        app_config.l1_rpc_url.clone(),
                        None,
                    )
                    .ok()
                    .map(|c| Arc::new(c) as _)
                } else {
                    None
                };
            snapchain::api::initialize(
                &app_config.api,
                node.block_stores.db.clone(),
                hub_event_senders,
                node.shard_stores.clone(),
                Some(api_hyper_stores),
                api_chain_client,
                Some(statsd_client.clone()),
            )
        };

        let api_handler = api_system.as_ref().map(|s| {
            let mut h = s.http_handler.clone();
            h.set_statsd(statsd_client.clone());
            h
        });
        let api_search_indexer = api_system.as_ref().and_then(|s| s.search_indexer.clone());

        let l1_validator = Arc::new(L1Validator::new(
            chains_clients,
            node.shard_stores.clone(),
            Box::new(routing::ShardRouter {}),
            app_config.consensus.num_shards,
            app_config.fc_network,
            app_config.l1_gate.cache_config(),
        ));

        let info_stats_task = start_servers(
            &app_config,
            gossip_tx.clone(),
            local_peer_id,
            mempool_tx.clone(),
            shutdown_tx,
            onchain_events_request_tx,
            fname_request_tx,
            statsd_client,
            node.shard_stores.clone(),
            node.shard_senders.clone(),
            node.block_stores.clone(),
            l1_validator,
            replicator,
            local_state_store.clone(),
            api_handler,
            api_search_indexer,
        )
        .await;

        let mut shards_finished_syncing = HashSet::new();
        let shutdown = shutdown_signal();
        tokio::pin!(shutdown);
        loop {
            select! {
                signal = &mut shutdown => {
                    info!(signal, "Received shutdown signal, shutting down");
                    info_stats_task.shutdown().await;
                    close_gossip_connections(&gossip_tx).await;
                    if let Some(api) = api_system {
                        shut_down_api(api).await;
                    }
                    node.stop();
                    return Ok(());
                }
                _ = shutdown_rx.recv() => {
                    error!("Received shutdown signal, shutting down");
                    info_stats_task.shutdown().await;
                    close_gossip_connections(&gossip_tx).await;
                    if let Some(api) = api_system {
                        shut_down_api(api).await;
                    }
                    node.stop();
                    return Ok(());
                }
                Some(msg) = system_rx.recv() => {
                    match msg {
                        SystemMessage::ReadNodeFinishedInitialSync {shard_id} => {
                            info!({shard_id}, "Initial sync completed for shard");
                            shards_finished_syncing.insert(shard_id);
                            // [num_shards] doesn't account for the block shard, so account for it manually
                            if shards_finished_syncing.len() as u32 == app_config.consensus.num_shards + 1 {
                                info!("Initial sync completed for all shards");

                                if let Err(err) = sync_complete_tx.send(true)
                                {
                                    // This happens if there's no block retention threshold configured
                                    info!("Could not send sync complete message to jobs: {}", err.to_string());
                                }

                                if let Err(err) =
                                gossip_tx.send(GossipEvent::SubscribeToDecidedValuesTopic()).await {
                                    panic!("Could not send sync complete message to gossip: {}", err.to_string());
                                }
                            }
                        }
                        SystemMessage::BlockRequest {block_event_seqnum: _ , block_tx: _ } => {},
                        SystemMessage::MalachiteNetwork(shard, event) => {
                            // Forward to appropriate consensus actors
                            node.dispatch_network_event(shard, event);
                        },
                        SystemMessage::Mempool(request) => {
                            if let Err(err) = mempool_tx.try_send(request) {
                                if let MempoolRequest::AddMessage(_, _, Some(reply)) = err.into_inner() {
                                    let _ = reply.send(Err(snapchain::core::error::HubError::unavailable("read-node mempool unavailable")));
                                }
                            }
                        },
                        SystemMessage::DecidedValueForReadNode(decided_value) => {
                            node.dispatch_decided_value(decided_value);
                        }
                        SystemMessage::ExitWithError(err) => {
                            error!("Exiting due to: {}", err);
                            SHUTTING_DOWN.store(true, Ordering::SeqCst);
                            info_stats_task.shutdown().await;
                            node.stop();
                            if let Some(api) = api_system {
                                shut_down_api(api).await;
                            }
                            return Err(err.into());
                        }
                    }
                }
            }
        }
    } else {
        let (shard_decision_tx, shard_decision_rx) = broadcast::channel(100);

        let (block_tx, block_rx) = broadcast::channel(1000);

        // Setup post-commit channel if replication is enabled
        let (engine_post_commit_tx, engine_post_commit_rx) = if app_config.replication.enable {
            // TODO: consider increasing the buffer size to prevent blocking across multiple shards
            let (tx, rx) = mpsc::channel::<PostCommitMessage>(1);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let node = SnapchainNode::create(
            keypair.clone(),
            app_config.consensus.clone(),
            local_peer_id,
            gossip_tx.clone(),
            shard_decision_tx,
            Some(block_tx.clone()),
            messages_request_tx,
            local_state_store.clone(),
            app_config.rocksdb_dir.clone(),
            statsd_client.clone(),
            app_config.fc_network,
            registry,
            engine_post_commit_tx,
            Some(shared_block_cache.clone()),
        )
        .await;

        schedule_background_jobs(
            &app_config,
            node.shard_stores.clone(),
            node.block_stores.clone(),
            sync_complete_rx,
            statsd_client.clone(),
        )
        .await;

        let mut mempool = Mempool::new(
            app_config.mempool.clone(),
            app_config.fc_network,
            mempool_rx,
            messages_request_rx,
            app_config.consensus.num_shards,
            node.shard_stores.clone(),
            node.block_stores.clone(),
            gossip_tx.clone(),
            shard_decision_rx,
            block_rx,
            statsd_client.clone(),
        );
        spawn_critical(
            "Mempool",
            async move { mempool.run().await },
            system_tx.clone(),
        );

        if !app_config.fnames.disable {
            let mut fetcher = snapchain::connectors::fname::Fetcher::new(
                app_config.fnames.clone(),
                mempool_tx.clone(),
                statsd_client.clone(),
                local_state_store.clone(),
                fname_request_rx,
            );

            tokio::spawn(async move {
                fetcher.run().await;
            });
        }

        if !app_config.onchain_events.rpc_url.is_empty() {
            let mut onchain_events_subscriber =
                snapchain::connectors::onchain_events::Subscriber::new(
                    &app_config.onchain_events,
                    node_local_state::Chain::Optimism,
                    app_config.fc_network,
                    mempool_tx.clone(),
                    statsd_client.clone(),
                    local_state_store.clone(),
                    onchain_events_request_rx,
                )?;
            tokio::spawn(async move {
                let result = onchain_events_subscriber.run().await;
                match result {
                    Ok(()) => {}
                    Err(e) => {
                        error!("Error subscribing to on chain events on optimism {:#?}", e);
                    }
                }
            });
        }

        if !app_config.base_onchain_events.rpc_url.is_empty() {
            let mut onchain_events_subscriber =
                snapchain::connectors::onchain_events::Subscriber::new(
                    &app_config.base_onchain_events,
                    node_local_state::Chain::Base,
                    app_config.fc_network,
                    mempool_tx.clone(),
                    statsd_client.clone(),
                    local_state_store.clone(),
                    onchain_events_request_tx.subscribe(),
                )?;
            tokio::spawn(async move {
                let result = onchain_events_subscriber.run().await;
                match result {
                    Ok(()) => {}
                    Err(e) => {
                        error!("Error subscribing to on chain events on base {:#?}", e);
                    }
                }
            });
        }

        // Setup replication if enabled
        let replicator: Option<Arc<replication::Replicator>> = if app_config.replication.enable {
            let replicator = create_replicator(
                &app_config,
                node.shard_stores.clone(),
                statsd_client.clone(),
            );

            match replicator {
                Ok(replicator) => {
                    let spawned_replicator = replicator.clone();
                    tokio::spawn(async move {
                        replication::replicator::run(
                            spawned_replicator,
                            engine_post_commit_rx.unwrap(),
                        )
                        .await;
                    });
                    Some(replicator)
                }
                Err(e) => {
                    error!("Could not create replicator: {}", e);
                    None
                }
            }
        } else {
            None
        };

        // Applying committed shard-0 events is required for consistent signer,
        // account and other shared state on each data shard. It always runs on
        // validators, independently of external chain listeners and fork config.
        for shard_id in app_config.consensus.shard_ids.iter() {
            let senders = node.shard_senders.get(shard_id).unwrap();
            let mut block_receiver = BlockReceiver {
                shard_id: *shard_id,
                stores: node.shard_stores.get(shard_id).unwrap().clone(),
                block_rx: block_tx.subscribe(),
                mempool_tx: mempool_tx.clone(),
                system_tx: system_tx.clone(),
                event_rx: senders.events_tx.subscribe(),
                validator_sets: app_config.consensus.to_stored_validator_sets(0), // We care about the validator sets for shard 0 blocks only
                config: app_config.block_receiver.clone(),
                statsd: statsd_client.clone(),
            };
            tokio::spawn(async move { block_receiver.run().await });
        }

        let l1_validator = Arc::new(L1Validator::new(
            chains_clients,
            node.shard_stores.clone(),
            Box::new(routing::ShardRouter {}),
            app_config.consensus.num_shards,
            app_config.fc_network,
            app_config.l1_gate.cache_config(),
        ));
        let (gossip_l1_gate, gossip_l1_gate_worker) = GossipL1Gate::new(
            app_config.l1_gate.clone(),
            l1_validator.clone(),
            app_config.fc_network,
            mempool_tx.clone(),
            statsd_client.clone(),
        );
        tokio::spawn(gossip_l1_gate_worker.run());

        if let Some(hyper_engine) = node.hyper_block_engine.clone() {
            let mut hyper_block_rx = block_tx.subscribe();
            let hyper_gossip_tx = gossip_tx.clone();
            tokio::spawn(async move {
                loop {
                    match hyper_block_rx.recv().await {
                        Ok(block) => {
                            let state_root = {
                                let mut engine = hyper_engine.lock().await;
                                engine.commit_block(&block);
                                engine.current_state_root()
                            };
                            let envelope =
                                snapchain_hyper::build_envelope_for_block(&block, state_root)
                                    .into();
                            if let Err(err) = hyper_gossip_tx
                                .send(GossipEvent::BroadcastHyperEnvelope(envelope))
                                .await
                            {
                                warn!(reason = ?err, "Failed to broadcast hyper envelope");
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            warn!(skipped, "Hyper block subscriber lagged behind");
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
        }

        // Build hyper stores for API search backfill (includes pruned messages)
        let api_hyper_stores: HashMap<u32, _> = node
            .shard_stores
            .iter()
            .map(|(&id, s)| {
                (
                    id,
                    s.with_state_context(snapchain::hyper::StateContext::Hyper),
                )
            })
            .collect();

        // Initialize API indexing system if enabled
        let api_system = {
            let hub_event_senders: Vec<(u32, broadcast::Sender<snapchain::proto::HubEvent>)> = node
                .shard_senders
                .iter()
                .map(|(shard_id, senders)| (*shard_id, senders.events_tx.clone()))
                .collect();
            let api_chain_client: Option<Arc<dyn snapchain::connectors::onchain_events::ChainAPI>> =
                if !app_config.l1_rpc_url.is_empty() {
                    snapchain::connectors::onchain_events::RealL1Client::new(
                        app_config.l1_rpc_url.clone(),
                        None,
                    )
                    .ok()
                    .map(|c| Arc::new(c) as _)
                } else {
                    None
                };
            snapchain::api::initialize(
                &app_config.api,
                node.block_stores.db.clone(),
                hub_event_senders,
                node.shard_stores.clone(),
                Some(api_hyper_stores),
                api_chain_client,
                Some(statsd_client.clone()),
            )
        };

        let api_handler = api_system.as_ref().map(|s| {
            let mut h = s.http_handler.clone();
            h.set_statsd(statsd_client.clone());
            h
        });
        let api_search_indexer = api_system.as_ref().and_then(|s| s.search_indexer.clone());

        let info_stats_task = start_servers(
            &app_config,
            gossip_tx.clone(),
            local_peer_id,
            mempool_tx.clone(),
            shutdown_tx.clone(),
            onchain_events_request_tx,
            fname_request_tx,
            statsd_client,
            node.shard_stores.clone(),
            node.shard_senders.clone(),
            node.block_stores.clone(),
            l1_validator,
            replicator,
            local_state_store.clone(),
            api_handler,
            api_search_indexer,
        )
        .await;

        // TODO(aditi): We may want to reconsider this code when we upload snapshots on a schedule.
        if app_config.snapshot.backup_on_startup {
            let shard_ids = app_config.consensus.shard_ids.clone();
            let block_stores = node.block_stores.clone();
            let mut dbs = HashMap::new();
            dbs.insert(0, block_stores.db.clone());
            node.shard_stores
                .iter()
                .for_each(|(shard_id, shard_store)| {
                    dbs.insert(*shard_id, shard_store.shard_store.db.clone());
                });
            tokio::spawn(async move {
                info!(
                    "Backing up {:?} shard databases to {:?}",
                    shard_ids, app_config.snapshot.backup_dir
                );
                let timestamp = chrono::Utc::now().timestamp_millis();
                dbs.iter().for_each(|(shard_id, db)| {
                    snapchain::storage::db::backup::backup_db(
                        db.clone(),
                        &app_config.snapshot.backup_dir,
                        *shard_id,
                        timestamp,
                    )
                    .unwrap();
                });
            });
        }

        // Wait for the readiness signal before entering the consensus loop.
        // Today the signal fires synchronously at the end of
        // SnapchainNode::create(), so this returns immediately. The gate is in
        // place so a future change that introduces real concurrency in node
        // init (e.g., parallel shard DB open via spawn_blocking) can hold
        // consensus message dispatch until the actors are ready, without
        // changing the call site here.
        {
            let mut wal_replay_complete = node.wal_replay_complete.clone();
            if !*wal_replay_complete.borrow() {
                info!("Waiting for WAL replay to complete before consensus participation");
                let _ = wal_replay_complete.changed().await;
            }
            info!("Validator initialization complete; entering consensus loop");
        }

        // Kick it off
        let shutdown = shutdown_signal();
        tokio::pin!(shutdown);
        loop {
            select! {
                signal = &mut shutdown => {
                    info!(signal, "Received shutdown signal, shutting down");
                    info_stats_task.shutdown().await;
                    close_gossip_connections(&gossip_tx).await;
                    if let Some(api) = api_system {
                        shut_down_api(api).await;
                    }
                    node.stop();
                    return Ok(());
                }
                _ = shutdown_rx.recv() => {
                    error!("Received shutdown signal, shutting down");
                    info_stats_task.shutdown().await;
                    close_gossip_connections(&gossip_tx).await;
                    if let Some(api) = api_system {
                        shut_down_api(api).await;
                    }
                    node.stop();
                    return Ok(());
                }
                Some(msg) = system_rx.recv() => {
                    match msg {
                        SystemMessage::MalachiteNetwork(shard, event) => {
                            // Forward to appropriate consensus actors
                            node.dispatch(shard, event);
                        },
                        SystemMessage::Mempool(msg) => gossip_l1_gate.admit(msg),
                        SystemMessage::BlockRequest {block_event_seqnum, block_tx } => {
                            let block= node.block_stores.get_block_by_event_seqnum(block_event_seqnum);
                            block_tx.send(block).unwrap();
                        },
                        SystemMessage::DecidedValueForReadNode(_) => {
                            // Ignore these for validator nodes
                        }
                        SystemMessage::ReadNodeFinishedInitialSync{shard_id: _} => {
                            // Ignore these for validator nodes
                            sync_complete_tx.send(true)?; // TODO: is this necessary?
                        },
                        SystemMessage::ExitWithError(err) => {
                            error!("Exiting due to: {}", err);
                            SHUTTING_DOWN.store(true, Ordering::SeqCst);
                            info_stats_task.shutdown().await;
                            node.stop();
                            if let Some(api) = api_system {
                                shut_down_api(api).await;
                            }
                            return Err(err.into());
                        }
                    }
                }
            }
        }
    }
}
