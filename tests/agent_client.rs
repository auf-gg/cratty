mod fake_sshd;

use std::sync::Arc;
use std::time::Duration;

use agent::Identity;
use cratty::agent::{self as srv, Ask, keys};
use cratty::ssh::auth::{AuthPlan, Credential};
use cratty::ssh::{AuthMethod, CloseReason, FromSsh, HostKeyPolicy, SshConfig, spawn_ssh};
use fake_sshd::{AuthMode, FakeSshd};
use futures::StreamExt;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::Algorithm;

const DEADLINE: Duration = Duration::from_secs(10);

/// The socket folders a test made, removed when its thread ends: libtest runs each test
/// on a thread of its own, and by then the agent has stopped.
#[cfg(unix)]
struct SocketFolders(std::cell::RefCell<Vec<std::path::PathBuf>>);

#[cfg(unix)]
impl Drop for SocketFolders {
    fn drop(&mut self) {
        for dir in self.0.get_mut().drain(..) {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[cfg(unix)]
thread_local! {
    static SOCKET_FOLDERS: SocketFolders = SocketFolders(Default::default());
}

fn address(name: &str) -> srv::Address {
    let unique = format!("{}-{name}", std::process::id());
    #[cfg(windows)]
    {
        srv::Address::Pipe(format!(r"\\.\pipe\cratty-agent-client-{unique}"))
    }
    #[cfg(unix)]
    {
        // Own directory: bind restricts the socket's parent to 0700, which fails on a shared /tmp.
        let dir = std::env::temp_dir().join(format!("cratty-agent-client-{unique}"));
        SOCKET_FOLDERS.with(|folders| folders.0.borrow_mut().push(dir.clone()));
        srv::Address::Socket(dir.join("agent.sock"))
    }
}

fn start_agent(name: &str, allow: bool) -> (srv::Running, Arc<PrivateKey>) {
    start_agent_with(name, allow, Algorithm::Ed25519)
}

fn start_agent_with(
    name: &str,
    allow: bool,
    algorithm: Algorithm,
) -> (srv::Running, Arc<PrivateKey>) {
    let key = Arc::new(
        PrivateKey::random(&mut russh::keys::key::safe_rng(), algorithm).expect("key"),
    );
    let (running, mut asks) = srv::spawn(address(name)).expect("agent failed to start");

    let answering = key.clone();
    tokio::spawn(async move {
        let blob = keys::public_blob(answering.public_key()).expect("blob");
        while let Some(ask) = asks.next().await {
            match ask {
                Ask::Identities { reply } => {
                    let _ = reply.send(vec![Identity::new(blob.clone(), "key from the vault")]);
                }
                Ask::Sign(ask) => {
                    let answer = allow
                        .then(|| keys::sign(&answering, &ask.data, ask.hash).ok())
                        .flatten();
                    let _ = ask.reply.send(answer);
                }
            }
        }
    });

    (running, key)
}

fn config(sshd: &FakeSshd, agent: &srv::Running) -> SshConfig {
    let addr = sshd.addr();
    let plan = AuthPlan {
        order: vec![Credential::Agent],
    };
    let mut config = SshConfig::new(
        addr.ip().to_string(),
        addr.port(),
        sshd.user(),
        AuthMethod::Plan(plan),
    );
    config.host_key_policy = HostKeyPolicy::Fingerprints(vec![sshd.fingerprint()]);
    config.agent = Some(agent.address().clone());
    config
}

async fn outcome(session: &mut cratty::ssh::SshSession) -> Result<(), String> {
    let deadline = tokio::time::sleep(DEADLINE);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            event = session.events.next() => match event {
                Some(FromSsh::Connected { .. }) => return Ok(()),
                Some(FromSsh::Closed(CloseReason::Error(error))) => return Err(error),
                Some(FromSsh::Closed(other)) => return Err(format!("{other:?}")),
                Some(_) => {}
                None => return Err("event channel closed".into()),
            },
            () = &mut deadline => return Err("connection did not finish in time".into()),
        }
    }
}

#[tokio::test]
async fn client_logs_in_with_key_from_its_agent() {
    let sshd = FakeSshd::start_with_auth(AuthMode::PublicKeyOnly).await;
    let (agent, key) = start_agent("ok", true);

    let mut session = spawn_ssh(config(&sshd, &agent)).expect("session thread failed to start");
    let result = outcome(&mut session).await;
    assert!(
        result.is_ok(),
        "sign-in through our own agent failed: {result:?}"
    );

    let expected = key
        .public_key()
        .fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
        .to_string();
    assert_eq!(sshd.public_key(), Some(expected));
}

/// An RSA key through the agent: the request must name rsa-sha2-*, as the signature the
/// agent makes, not the SHA-1 `ssh-rsa` that OpenSSH 8.8 and later refuse.
#[tokio::test]
async fn client_logs_in_with_an_rsa_key_from_its_agent() {
    let sshd = FakeSshd::start_with_auth(AuthMode::PublicKeyOnly).await;
    let (agent, key) = start_agent_with("rsa", true, Algorithm::Rsa { hash: None });

    let mut session = spawn_ssh(config(&sshd, &agent)).expect("session thread failed to start");
    let result = outcome(&mut session).await;
    assert!(result.is_ok(), "sign-in with an RSA key from the agent failed: {result:?}");

    let expected = key
        .public_key()
        .fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
        .to_string();
    assert_eq!(sshd.public_key(), Some(expected));
}

#[tokio::test]
async fn signing_refusal_neither_lets_in_nor_hangs() {
    let sshd = FakeSshd::start_with_auth(AuthMode::PublicKeyOnly).await;
    let (agent, _key) = start_agent("refused", false);

    let mut session = spawn_ssh(config(&sshd, &agent)).expect("session thread failed to start");
    let result = outcome(&mut session).await;

    assert!(result.is_err(), "there was nothing to sign in with without a signature");
    let error = result.unwrap_err();
    assert!(
        !error.contains("did not finish in time"),
        "the refusal must arrive immediately, not by timeout: {error}"
    );
    assert!(
        sshd.public_key().is_none(),
        "server should not have let anyone in"
    );
}
