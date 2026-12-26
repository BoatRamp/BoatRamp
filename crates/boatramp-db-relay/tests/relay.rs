//! The relay engine end to end on loopback: admission (identity, tenancy, lease, isolation,
//! login identity, caps), the splice, revocation, and the counters.
#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::Duration;

use boatramp_db_relay::{
    Engine, Guest, Listener, Policy, Relay, Server, SocketDir, Tenant, socket_path,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A fake Postgres server: reads the startup packet, then answers every `ping` with `pong`.
async fn pg_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let Ok(len) = s.read_u32().await else { return };
                let mut body = vec![0u8; len as usize - 4];
                if s.read_exact(&mut body).await.is_err() {
                    return;
                }
                let mut buf = [0u8; 4];
                while s.read_exact(&mut buf).await.is_ok() {
                    if &buf == b"ping" && s.write_all(b"pong").await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// A fake MySQL server: sends a greeting, reads the handshake response, then answers `ping`.
async fn mysql_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let greeting = b"\x0a8.0.0\0";
                let mut pkt = vec![greeting.len() as u8, 0, 0, 0];
                pkt.extend_from_slice(greeting);
                if s.write_all(&pkt).await.is_err() {
                    return;
                }
                let mut head = [0u8; 4];
                if s.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut body = vec![0u8; usize::from(head[0])];
                if s.read_exact(&mut body).await.is_err() {
                    return;
                }
                let mut buf = [0u8; 4];
                while s.read_exact(&mut buf).await.is_ok() {
                    if &buf == b"ping" && s.write_all(b"pong").await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn tenant(user: &str, db: &str) -> Tenant {
    Tenant {
        users: BTreeSet::from([user.to_string()]),
        databases: BTreeSet::from([db.to_string()]),
    }
}

fn policy(port: u16, upstream: SocketAddr, engine: Engine, guest_project: &str) -> Policy {
    Policy {
        generation: 1,
        lease_secs: 30,
        isolation_in_force: true,
        listeners: vec![Listener {
            device: None,
            addr: "127.0.0.1".parse().unwrap(),
        }],
        servers: BTreeMap::from([(
            port,
            Server {
                name: "pg".into(),
                engine,
                upstream: vec![upstream],
                tenants: BTreeMap::from([("acme".to_string(), tenant("acme_rt", "app_acme"))]),
            },
        )]),
        guests: vec![Guest {
            ip: "127.0.0.1".parse().unwrap(),
            device: None,
            project: guest_project.into(),
            workload: "web".into(),
            replica: 0,
        }],
        sockets: Vec::new(),
        isolation_lease_secs: 0,
        reserve_ports: Vec::new(),
        max_sessions_per_tenant: 0,
    }
}

fn startup(user: &str, db: &str) -> Vec<u8> {
    let mut body = 196_608u32.to_be_bytes().to_vec();
    for (k, v) in [("user", user), ("database", db)] {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut out = ((body.len() + 4) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

/// Connect, send `opening`, then `ping`: `true` when `pong` comes back.
async fn round_trip(port: u16, opening: &[u8]) -> bool {
    let Ok(mut c) = TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    if c.write_all(opening).await.is_err() || c.write_all(b"ping").await.is_err() {
        return false;
    }
    let mut buf = [0u8; 4];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut buf)).await,
        Ok(Ok(_))
    ) && &buf == b"pong"
}

fn refused(relay: &Relay, project: &str, reason: &str) -> u64 {
    relay
        .stats()
        .iter()
        .filter(|s| s.project == project)
        .filter_map(|s| s.refused.get(reason))
        .sum()
}

#[tokio::test]
async fn a_tenant_reaches_its_own_database_and_nothing_else() {
    let upstream = pg_server().await;
    let port = free_port();
    let relay = Relay::new();
    relay
        .apply(policy(port, upstream, Engine::Postgres, "acme"))
        .unwrap();
    assert!(round_trip(port, &startup("acme_rt", "app_acme")).await);
    // Another tenant's database or user: refused before anything reaches the server.
    assert!(!round_trip(port, &startup("acme_rt", "app_beta")).await);
    assert!(!round_trip(port, &startup("beta_rt", "app_acme")).await);
    let stats = relay.stats();
    let acme = stats.iter().find(|s| s.project == "acme").unwrap();
    assert_eq!(acme.accepted, 1);
    assert_eq!(acme.refused.get("foreign-login"), Some(&2));
}

/// `transport: unix`: a tenant project gets a socket per server it may reach in its own
/// directory; a connection on it is that project's (and still has its login checked); a
/// non-tenant project gets none; a removed tenancy removes the socket and resets its sessions.
#[tokio::test]
async fn a_project_socket_is_that_project_s_and_follows_its_tenancy() {
    let upstream = pg_server().await;
    let port = free_port();
    let root = tempfile::tempdir().unwrap();
    let mut p = policy(port, upstream, Engine::Postgres, "acme");
    p.guests.clear();
    p.sockets = vec![
        SocketDir {
            dir: root.path().join("acme"),
            project: "acme".into(),
        },
        SocketDir {
            dir: root.path().join("beta"),
            project: "beta".into(),
        },
    ];
    let relay = Relay::new();
    relay.apply(p.clone()).unwrap();
    let acme = socket_path(&root.path().join("acme"), Engine::Postgres, port);
    let beta = socket_path(&root.path().join("beta"), Engine::Postgres, port);
    assert!(acme.exists(), "a tenant's socket");
    assert!(
        !beta.exists(),
        "no socket for a project that is not a tenant"
    );
    let unix_round_trip = |path: std::path::PathBuf, opening: Vec<u8>| async move {
        let Ok(mut c) = tokio::net::UnixStream::connect(&path).await else {
            return false;
        };
        if c.write_all(&opening).await.is_err() || c.write_all(b"ping").await.is_err() {
            return false;
        }
        let mut buf = [0u8; 4];
        matches!(
            tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut buf)).await,
            Ok(Ok(_))
        ) && &buf == b"pong"
    };
    assert!(unix_round_trip(acme.clone(), startup("acme_rt", "app_acme")).await);
    assert!(
        !unix_round_trip(acme.clone(), startup("acme_rt", "app_beta")).await,
        "the login is still checked on a socket"
    );
    assert_eq!(refused(&relay, "acme", "foreign-login"), 1);
    // An open session on the socket, then the tenancy goes: the socket is removed and the
    // session reset.
    let mut held = tokio::net::UnixStream::connect(&acme).await.unwrap();
    held.write_all(&startup("acme_rt", "app_acme"))
        .await
        .unwrap();
    held.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    held.read_exact(&mut buf).await.unwrap();
    let mut revoked = p.clone();
    revoked.servers.get_mut(&port).unwrap().tenants.clear();
    relay.apply(revoked).unwrap();
    assert!(!acme.exists(), "the socket goes with the tenancy");
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        held.write_all(b"ping").await.is_err() || held.read(&mut buf).await.map_or(true, |n| n == 0)
    })
    .await;
    assert_eq!(
        ended.ok(),
        Some(true),
        "the open session on the socket was reset"
    );
}

#[tokio::test]
async fn non_tenants_unknown_sources_stale_policies_and_missing_isolation_are_refused() {
    let upstream = pg_server().await;
    let port = free_port();
    let relay = Relay::new();
    let ok = startup("acme_rt", "app_acme");

    relay
        .apply(policy(port, upstream, Engine::Postgres, "beta"))
        .unwrap();
    assert!(!round_trip(port, &ok).await, "beta holds no tenancy");
    assert_eq!(refused(&relay, "beta", "not-a-tenant"), 1);

    let mut nobody = policy(port, upstream, Engine::Postgres, "acme");
    nobody.guests.clear();
    relay.apply(nobody).unwrap();
    assert!(!round_trip(port, &ok).await, "an unknown source");
    assert_eq!(refused(&relay, "?", "unknown-source"), 1);

    let mut no_iso = policy(port, upstream, Engine::Postgres, "acme");
    no_iso.isolation_in_force = false;
    relay.apply(no_iso).unwrap();
    assert!(!round_trip(port, &ok).await, "isolation not in force");
    assert_eq!(refused(&relay, "?", "isolation-not-in-force"), 1);

    let mut short = policy(port, upstream, Engine::Postgres, "acme");
    short.lease_secs = 1;
    relay.apply(short).unwrap();
    assert!(round_trip(port, &ok).await, "fresh: admitted");
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert!(
        !round_trip(port, &ok).await,
        "the lease ran out: nothing new"
    );
    assert_eq!(refused(&relay, "?", "stale-policy"), 1);
}

/// The isolation flag holds only for its own (short) lease: once it runs out, TCP admissions
/// stop even while the policy itself is still fresh.
#[tokio::test]
async fn the_isolation_flag_expires_before_the_policy() {
    let upstream = pg_server().await;
    let port = free_port();
    let relay = Relay::new();
    let ok = startup("acme_rt", "app_acme");
    let mut p = policy(port, upstream, Engine::Postgres, "acme");
    p.isolation_lease_secs = 1;
    relay.apply(p).unwrap();
    assert!(round_trip(port, &ok).await);
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert!(!round_trip(port, &ok).await, "the isolation lease ran out");
    assert_eq!(refused(&relay, "?", "isolation-not-in-force"), 1);
}

/// An empty allowed set admits nothing (fail closed).
#[tokio::test]
async fn an_empty_login_set_refuses() {
    let upstream = pg_server().await;
    let port = free_port();
    let relay = Relay::new();
    let mut p = policy(port, upstream, Engine::Postgres, "acme");
    let t = p
        .servers
        .get_mut(&port)
        .unwrap()
        .tenants
        .get_mut("acme")
        .unwrap();
    t.users.clear();
    relay.apply(p).unwrap();
    assert!(!round_trip(port, &startup("acme_rt", "app_acme")).await);
    assert_eq!(refused(&relay, "acme", "foreign-login"), 1);
}

/// The relay holds the whole reserved range; a server port another process already holds is
/// reported unbound (so the node routes nothing to it).
#[tokio::test]
async fn the_range_is_held_and_a_squatted_port_is_reported() {
    let upstream = pg_server().await;
    let squatter = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = squatter.local_addr().unwrap().port();
    let free = free_port();
    let spare = free_port();
    let relay = Relay::new();
    let mut p = policy(free, upstream, Engine::Postgres, "acme");
    let server = p.servers.get(&free).unwrap().clone();
    p.servers.insert(taken, server);
    p.reserve_ports = vec![free, taken, spare];
    assert!(relay.apply(p).is_err(), "the squatted port is an error");
    assert_eq!(relay.unbound_ports(), vec![taken]);
    // The spare reserved port is held: nobody else can bind it now.
    assert!(std::net::TcpListener::bind(("127.0.0.1", spare)).is_err());
    // And refuses: no server behind it.
    assert!(!round_trip(spare, &startup("acme_rt", "app_acme")).await);
    assert!(round_trip(free, &startup("acme_rt", "app_acme")).await);
    drop(squatter);
}

/// A refused Postgres login never costs the server a connection: the opening is checked before
/// the relay dials it.
#[tokio::test]
async fn a_refused_postgres_login_never_dials_the_server() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = l.local_addr().unwrap();
    let dialled = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = dialled.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = l.accept().await {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let port = free_port();
    let relay = Relay::new();
    relay
        .apply(policy(port, upstream, Engine::Postgres, "acme"))
        .unwrap();
    assert!(!round_trip(port, &startup("acme_rt", "app_beta")).await);
    // An idle client that never sends its opening does not either.
    let _idle = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(dialled.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// Cancel requests are rate-limited per project.
#[tokio::test]
async fn cancel_requests_are_rate_limited() {
    let upstream = pg_server().await;
    let port = free_port();
    let relay = Relay::new();
    relay
        .apply(policy(port, upstream, Engine::Postgres, "acme"))
        .unwrap();
    let mut cancel = 16u32.to_be_bytes().to_vec();
    cancel.extend_from_slice(&80_877_102u32.to_be_bytes());
    cancel.extend_from_slice(&[0u8; 8]);
    let mut held = Vec::new();
    for _ in 0..30 {
        if let Ok(mut c) = TcpStream::connect(("127.0.0.1", port)).await {
            let _ = c.write_all(&cancel).await;
            held.push(c);
        }
    }
    let mut limited = 0;
    for _ in 0..50 {
        limited = refused(&relay, "acme", "cancel-rate");
        if limited >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(limited >= 5, "{:?}", relay.stats());
}

#[tokio::test]
async fn a_removed_tenancy_resets_its_open_sessions() {
    let upstream = pg_server().await;
    let port = free_port();
    let relay = Relay::new();
    relay
        .apply(policy(port, upstream, Engine::Postgres, "acme"))
        .unwrap();
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    c.write_all(&startup("acme_rt", "app_acme")).await.unwrap();
    c.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    assert_eq!(relay.sessions(), 1);
    // The tenancy goes away.
    let mut revoked = policy(port, upstream, Engine::Postgres, "acme");
    revoked.servers.get_mut(&port).unwrap().tenants.clear();
    relay.apply(revoked).unwrap();
    let r = tokio::time::timeout(Duration::from_secs(3), c.read(&mut buf)).await;
    assert!(
        matches!(r, Ok(Ok(0)) | Ok(Err(_))),
        "the session is cut at once: {r:?}"
    );
    let acme = relay
        .stats()
        .into_iter()
        .find(|s| s.project == "acme")
        .unwrap();
    assert_eq!(acme.revoked, 1);
    // ...and nothing new gets in.
    assert!(!round_trip(port, &startup("acme_rt", "app_acme")).await);
}

#[tokio::test]
async fn a_tenant_s_sessions_are_capped() {
    let upstream = pg_server().await;
    let port = free_port();
    let relay = Relay::new();
    let mut p = policy(port, upstream, Engine::Postgres, "acme");
    p.max_sessions_per_tenant = 1;
    relay.apply(p).unwrap();
    let mut first = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    first
        .write_all(&startup("acme_rt", "app_acme"))
        .await
        .unwrap();
    first.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    first.read_exact(&mut buf).await.unwrap();
    assert!(!round_trip(port, &startup("acme_rt", "app_acme")).await);
    assert_eq!(refused(&relay, "acme", "session-cap"), 1);
    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        round_trip(port, &startup("acme_rt", "app_acme")).await,
        "a slot freed"
    );
}

#[tokio::test]
async fn a_mysql_login_is_checked_after_the_server_greets() {
    let upstream = mysql_server().await;
    let port = free_port();
    let relay = Relay::new();
    relay
        .apply(policy(port, upstream, Engine::Mysql, "acme"))
        .unwrap();
    let login = |user: &str| {
        let mut p = 0x0000_8200u32.to_le_bytes().to_vec();
        p.extend_from_slice(&[0u8; 28]);
        p.extend_from_slice(user.as_bytes());
        p.extend_from_slice(b"\0\0");
        let mut pkt = vec![p.len() as u8, 0, 0, 1];
        pkt.extend_from_slice(&p);
        pkt
    };
    let attempt = |user: &'static str| async move {
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut head = [0u8; 4];
        c.read_exact(&mut head).await.unwrap();
        let mut greeting = vec![0u8; usize::from(head[0])];
        c.read_exact(&mut greeting).await.unwrap();
        c.write_all(&login(user)).await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        matches!(
            tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut buf)).await,
            Ok(Ok(_))
        ) && &buf == b"pong"
    };
    assert!(attempt("acme_rt").await);
    assert!(!attempt("beta_rt").await);
    assert_eq!(refused(&relay, "acme", "foreign-login"), 1);
}

#[tokio::test]
async fn a_drained_relay_accepts_nothing_new_but_keeps_its_sessions() {
    let upstream = pg_server().await;
    let port = free_port();
    let relay = Relay::new();
    relay
        .apply(policy(port, upstream, Engine::Postgres, "acme"))
        .unwrap();
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    c.write_all(&startup("acme_rt", "app_acme")).await.unwrap();
    relay.drain();
    tokio::time::sleep(Duration::from_millis(100)).await;
    c.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong", "the open session survives the drain");
    assert!(relay.listening().is_empty());
    assert!(!round_trip(port, &startup("acme_rt", "app_acme")).await);
}

#[tokio::test]
async fn a_newer_relay_takes_over_the_port_while_the_old_one_drains() {
    let upstream = pg_server().await;
    let port = free_port();
    let old = Relay::new();
    old.apply(policy(port, upstream, Engine::Postgres, "acme"))
        .unwrap();
    let mut session = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    session
        .write_all(&startup("acme_rt", "app_acme"))
        .await
        .unwrap();
    // The new relay binds the same port (SO_REUSEPORT), then the old one drains.
    let new = Relay::new();
    new.apply(policy(port, upstream, Engine::Postgres, "acme"))
        .unwrap();
    old.drain();
    old.listeners_closed().await;
    for _ in 0..5 {
        assert!(round_trip(port, &startup("acme_rt", "app_acme")).await);
    }
    session.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    session.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong", "the old relay's session lives on");
    assert_eq!(
        new.stats()[0].accepted,
        5,
        "new connections go to the new relay"
    );
}

#[tokio::test]
async fn the_control_socket_pushes_policies_and_reports() {
    let upstream = pg_server().await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("relay.sock");
    let path = sock.clone();
    tokio::spawn(async move {
        boatramp_db_relay::run(&path, "test", None).await.unwrap();
    });
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let answer = boatramp_db_relay::control::request(
        &sock,
        &boatramp_db_relay::control::Request::Push {
            policy: Box::new(policy(port, upstream, Engine::Postgres, "acme")),
            held: Vec::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(answer.protocol, boatramp_db_relay::control::PROTOCOL);
    assert!(answer.error.is_none(), "{:?}", answer.error);
    assert!(round_trip(port, &startup("acme_rt", "app_acme")).await);
    let status =
        boatramp_db_relay::control::request(&sock, &boatramp_db_relay::control::Request::Status)
            .await
            .unwrap();
    assert_eq!(status.generation, 1);
    assert_eq!(status.stats[0].accepted, 1);
    assert!(status.audit.iter().any(|e| e.event == "accept"));
}

/// The node holds the relay's listening sockets (handed over on the control socket): when the
/// relay exits, the port stays held — a client connecting in the gap is queued, not refused, and
/// no other process can bind it — and the next relay listens on the very same socket.
#[cfg(unix)]
#[tokio::test]
async fn the_node_holds_the_ports_across_a_relay_restart() {
    use boatramp_db_relay::control::{Request, exchange, request};
    let upstream = pg_server().await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let start = |name: &str| {
        let sock = dir.path().join(name);
        let path = sock.clone();
        let task = tokio::spawn(async move {
            boatramp_db_relay::run(&path, "test", None).await.unwrap();
        });
        (sock, task)
    };
    let wait = |sock: std::path::PathBuf| async move {
        for _ in 0..100 {
            if sock.exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the relay never came up");
    };
    let p = policy(port, upstream, Engine::Postgres, "acme");
    let (a, a_task) = start("a.sock");
    wait(a.clone()).await;
    let push = Request::Push {
        policy: Box::new(p.clone()),
        held: Vec::new(),
    };
    let (answer, held) = exchange(&a, &push, Vec::new()).await.unwrap();
    assert_eq!(
        answer.fds.len(),
        1,
        "the relay hands its listening socket: {:?}",
        answer.fds
    );
    assert_eq!(held.len(), 1);
    // Already held: a second push hands nothing more.
    let again = Request::Push {
        policy: Box::new(p.clone()),
        held: answer.fds.clone(),
    };
    assert!(exchange(&a, &again, Vec::new()).await.unwrap().1.is_empty());
    // Relay A goes away entirely.
    request(&a, &Request::Drain).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), a_task)
        .await
        .unwrap()
        .unwrap();
    // The port is still held (by the node): no one else can bind it, and a client connecting now
    // is queued.
    assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_err());
    let mut early = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("queued, not refused");
    early
        .write_all(&startup("acme_rt", "app_acme"))
        .await
        .unwrap();
    // Relay B gets the held socket and serves on it — including the queued client.
    let (b, _b_task) = start("b.sock");
    wait(b.clone()).await;
    exchange(
        &b,
        &Request::Give {
            keys: answer.fds.clone(),
        },
        held,
    )
    .await
    .unwrap();
    let push_b = Request::Push {
        policy: Box::new(p.clone()),
        held: answer.fds.clone(),
    };
    let (b_answer, more) = exchange(&b, &push_b, Vec::new()).await.unwrap();
    assert!(b_answer.error.is_none(), "{:?}", b_answer.error);
    assert!(more.is_empty(), "the node already holds it");
    early.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), early.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        &buf, b"pong",
        "the client queued in the gap is served by the next relay"
    );
    assert!(round_trip(port, &startup("acme_rt", "app_acme")).await);
}

/// A descriptor handed over that is not the listening socket its key names (here, a connected
/// stream under the key of a relay port) is never listened on: the relay binds the port itself
/// and serves on it.
#[cfg(unix)]
#[tokio::test]
async fn a_handed_over_descriptor_that_is_no_listener_is_ignored() {
    use boatramp_db_relay::control::{Request, exchange};
    let upstream = pg_server().await;
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("relay.sock");
    let path = sock.clone();
    tokio::spawn(async move {
        boatramp_db_relay::run(&path, "test", None).await.unwrap();
    });
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let bait = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = std::net::TcpStream::connect(bait.local_addr().unwrap()).unwrap();
    let key = boatramp_db_relay::policy::listen_key(None, "127.0.0.1".parse().unwrap(), port);
    exchange(
        &sock,
        &Request::Give { keys: vec![key] },
        vec![std::os::fd::OwnedFd::from(stream)],
    )
    .await
    .unwrap();
    let push = Request::Push {
        policy: Box::new(policy(port, upstream, Engine::Postgres, "acme")),
        held: Vec::new(),
    };
    let (answer, _) = exchange(&sock, &push, Vec::new()).await.unwrap();
    assert!(answer.error.is_none(), "{:?}", answer.error);
    assert!(
        round_trip(port, &startup("acme_rt", "app_acme")).await,
        "served on its own socket"
    );
    drop(bait);
}

/// The node never follows a symlink to reach a relay's control socket (a compromised relay owns
/// its control directory and could plant one to another socket of root's).
#[cfg(unix)]
#[tokio::test]
async fn a_symlinked_control_socket_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("relay.sock");
    let path = sock.clone();
    tokio::spawn(async move {
        boatramp_db_relay::run(&path, "test", None).await.unwrap();
    });
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let status = boatramp_db_relay::control::Request::Status;
    assert!(
        boatramp_db_relay::control::request(&sock, &status)
            .await
            .is_ok()
    );
    let link = dir.path().join("relay-planted.sock");
    std::os::unix::fs::symlink(&sock, &link).unwrap();
    assert!(
        boatramp_db_relay::control::request(&link, &status)
            .await
            .is_err(),
        "a symlink is never followed"
    );
}
