//! Signing in with a key pair against real OpenSSH (in Docker): a key file of each kind,
//! and keys served by Cratty's own agent, as keys from the vault are. OpenSSH is stricter
//! than the test server on russh: since 8.8 it refuses SHA-1 `ssh-rsa` signatures, and it
//! checks that a signature is of the kind the request named.

mod docker_sshd;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use agent::Identity;
use cratty::agent::{self as srv, Ask, keys};
use cratty::ssh::auth::{AuthPlan, Credential};
use cratty::ssh::{
    AuthMethod, CloseReason, FromSsh, HostKeyPolicy, PtySize, SshConfig, SshSession, spawn_ssh,
};
use futures::StreamExt;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::{Algorithm, EcdsaCurve, LineEnding};

use docker_sshd::{DockerSshd, USER};

const DEADLINE: Duration = Duration::from_secs(30);

fn config(sshd: &DockerSshd, order: Vec<Credential>) -> SshConfig {
    let addr = sshd.addr();
    let mut config = SshConfig::new(
        addr.ip().to_string(),
        addr.port(),
        USER,
        AuthMethod::Plan(AuthPlan { order }),
    );
    config.host_key_policy = HostKeyPolicy::Fingerprints(vec![sshd.fingerprint()]);
    config.pty = PtySize::new(80, 24);
    config
}

async fn outcome(session: &mut SshSession) -> Result<(), String> {
    loop {
        let event = tokio::time::timeout(DEADLINE, session.events.next())
            .await
            .map_err(|_| "no answer in time".to_owned())?;
        match event {
            Some(FromSsh::Connected { .. }) => return Ok(()),
            Some(FromSsh::Closed(CloseReason::Error(error))) => return Err(error),
            Some(FromSsh::Closed(other)) => return Err(format!("{other:?}")),
            Some(FromSsh::NeedSecret { prompt, .. }) => return Err(format!("asked: {prompt}")),
            Some(_) => {}
            None => return Err("event channel closed".into()),
        }
    }
}

fn key(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut russh::keys::key::safe_rng(), algorithm).expect("key")
}

fn key_file(name: &str, key: &PrivateKey) -> PathBuf {
    let path = std::env::temp_dir().join(format!("cratty-openssh-{}-{name}", std::process::id()));
    let text = key.to_openssh(LineEnding::LF).expect("serialize key");
    std::fs::write(&path, text.as_bytes()).expect("write key");
    path
}

fn authorize(sshd: &DockerSshd, key: &PrivateKey) {
    sshd.authorize_key(&key.public_key().to_openssh().expect("public key"));
}

async fn sign_in_with_file(algorithm: Algorithm, name: &str) {
    let Some(sshd) = DockerSshd::start() else {
        eprintln!("docker unavailable — {name} key file check skipped");
        return;
    };
    let key = key(algorithm);
    authorize(&sshd, &key);
    let path = key_file(name, &key);

    let mut session = spawn_ssh(config(&sshd, vec![Credential::Key(path.clone())])).expect("session");
    let result = outcome(&mut session).await;
    let _ = std::fs::remove_file(&path);
    assert!(result.is_ok(), "{name} key file was not accepted: {result:?}\n{}", sshd.logs());
}

#[tokio::test]
async fn ed25519_key_file() {
    sign_in_with_file(Algorithm::Ed25519, "ed25519").await;
}

#[tokio::test]
async fn ecdsa_key_file() {
    sign_in_with_file(Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 }, "ecdsa").await;
}

#[tokio::test]
async fn rsa_key_file() {
    sign_in_with_file(Algorithm::Rsa { hash: None }, "rsa").await;
}

fn agent_address(name: &str) -> srv::Address {
    let unique = format!("{}-{name}", std::process::id());
    #[cfg(windows)]
    {
        srv::Address::Pipe(format!(r"\\.\pipe\cratty-openssh-agent-{unique}"))
    }
    #[cfg(unix)]
    {
        let dir = std::env::temp_dir().join(format!("cratty-openssh-agent-{unique}"));
        srv::Address::Socket(dir.join("agent.sock"))
    }
}

/// Cratty's own agent with one key, signing every request, as for a key from the vault.
fn start_agent(name: &str, key: Arc<PrivateKey>) -> srv::Running {
    let (running, mut asks) = srv::spawn(agent_address(name)).expect("agent failed to start");
    tokio::spawn(async move {
        let blob = keys::public_blob(key.public_key()).expect("blob");
        while let Some(ask) = asks.next().await {
            match ask {
                Ask::Identities { reply } => {
                    let _ = reply.send(vec![Identity::new(blob.clone(), "key from the vault")]);
                }
                Ask::Sign(ask) => {
                    let _ = ask.reply.send(keys::sign(&key, &ask.data, ask.hash).ok());
                }
            }
        }
    });
    running
}

async fn sign_in_through_agent(algorithm: Algorithm, name: &str) {
    let Some(sshd) = DockerSshd::start() else {
        eprintln!("docker unavailable — {name} agent check skipped");
        return;
    };
    let key = Arc::new(key(algorithm));
    authorize(&sshd, &key);
    let agent = start_agent(name, key);

    let mut config = config(&sshd, vec![Credential::Agent]);
    config.agent = Some(agent.address().clone());
    let mut session = spawn_ssh(config).expect("session");
    let result = outcome(&mut session).await;
    assert!(result.is_ok(), "{name} key from the agent was not accepted: {result:?}\n{}", sshd.logs());
}

#[tokio::test]
async fn ed25519_key_through_the_agent() {
    sign_in_through_agent(Algorithm::Ed25519, "ed25519").await;
}

#[tokio::test]
async fn rsa_key_through_the_agent() {
    sign_in_through_agent(Algorithm::Rsa { hash: None }, "rsa").await;
}
