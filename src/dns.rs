//! Asking the DNS for the addresses of many names, and telling a name that
//! has none from one that could not be asked about.
//!
//! The system's own lookup gives one kind of error for both. The questions
//! go to the same name servers, those that this machine is set up to use.

use std::net::IpAddr;
#[cfg(test)]
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(test)]
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::{Resolver, ResolverBuilder, TokioResolver};
use tokio::sync::Semaphore;

/// How long a name server has to answer, and how often it is asked.
const QUESTION_TIMEOUT: Duration = Duration::from_secs(3);
const ATTEMPTS: usize = 2;

/// Names that are asked about at the same time.
const AT_ONCE: usize = 32;

/// Names in a row that may go without an answer before the name servers are
/// left alone. A single domain can have many names whose own servers are
/// gone, so this is more than one would allow another source.
const GIVE_UP_AFTER: usize = 24;

/// What the DNS says of a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Its addresses, of which there is at least one, sorted.
    Addresses(Vec<IpAddr>),
    /// It has none. It may still be an alias for another name, which then
    /// has none either.
    Nothing { alias: Option<String> },
    /// No name server gave an answer, and why.
    Failed(String),
}

pub struct Dns {
    /// What to ask through, or why nothing can be asked.
    resolver: Result<TokioResolver, String>,
    permits: Semaphore,
    failures: AtomicUsize,
}

impl Dns {
    /// Asks the name servers that this machine is set up to use.
    pub fn system() -> Self {
        let resolver = Resolver::builder_tokio()
            .and_then(build)
            .map_err(|error| format!("the system's DNS settings could not be used: {error}"));
        Dns::with(resolver)
    }

    /// Asks the name server at `server`.
    #[cfg(test)]
    pub fn at(server: SocketAddr) -> Self {
        let mut connection = ConnectionConfig::udp();
        connection.port = server.port();
        let servers = vec![NameServerConfig::new(server.ip(), true, vec![connection])];
        let config = ResolverConfig::from_name_servers(servers);
        let builder = Resolver::builder_with_config(config, TokioRuntimeProvider::default());
        Dns::with(build(builder).map_err(|error| error.to_string()))
    }

    fn with(resolver: Result<TokioResolver, String>) -> Self {
        Dns {
            resolver,
            permits: Semaphore::new(AT_ONCE),
            failures: AtomicUsize::new(0),
        }
    }

    pub async fn addresses(&self, name: &str) -> Answer {
        let resolver = match &self.resolver {
            Ok(resolver) => resolver,
            Err(reason) => return Answer::Failed(reason.clone()),
        };
        let _permit = self.permits.acquire().await.expect("never closed");
        if self.failures.load(Ordering::Relaxed) >= GIVE_UP_AFTER {
            return Answer::Failed("no name server answered about earlier names".into());
        }
        let answer = ask(resolver, name).await;
        match answer {
            Answer::Failed(_) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
            }
            _ => self.failures.store(0, Ordering::Relaxed),
        }
        answer
    }
}

fn build(mut builder: ResolverBuilder<TokioRuntimeProvider>) -> Result<TokioResolver, NetError> {
    let options = builder.options_mut();
    options.timeout = QUESTION_TIMEOUT;
    options.attempts = ATTEMPTS;
    builder.build()
}

async fn ask(resolver: &TokioResolver, name: &str) -> Answer {
    // Written out in full, so that no search domain is tried after it.
    let name = format!("{}.", name.trim_end_matches('.'));
    let (v4, v6) = tokio::join!(
        resolver.lookup(name.as_str(), RecordType::A),
        resolver.lookup(name.as_str(), RecordType::AAAA)
    );
    let mut addresses = Vec::new();
    let mut failure = None;
    for lookup in [v4, v6] {
        match lookup {
            Ok(lookup) => {
                addresses.extend(
                    lookup
                        .answers()
                        .iter()
                        .filter_map(|record| match &record.data {
                            RData::A(address) => Some(IpAddr::V4(address.0)),
                            RData::AAAA(address) => Some(IpAddr::V6(address.0).to_canonical()),
                            _ => None,
                        }),
                )
            }
            Err(error) if error.is_no_records_found() => {}
            Err(error) => failure = Some(error),
        }
    }
    if !addresses.is_empty() {
        addresses.sort_unstable();
        addresses.dedup();
        return Answer::Addresses(addresses);
    }
    if let Some(error) = failure {
        return Answer::Failed(match error {
            NetError::Timeout => "no name server answered in time".into(),
            other => other.to_string(),
        });
    }

    let alias = resolver.lookup(name.as_str(), RecordType::CNAME).await;
    let alias = alias.ok().and_then(|lookup| {
        lookup
            .answers()
            .iter()
            .find_map(|record| match &record.data {
                RData::CNAME(alias) => Some(alias.0.to_ascii()),
                _ => None,
            })
    });
    Answer::Nothing {
        alias: alias.map(|alias| alias.trim_end_matches('.').to_lowercase()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::name_server;

    #[tokio::test]
    async fn a_name_without_an_address_is_told_from_one_that_got_no_answer() {
        let server = name_server(&[
            ("both.test", "A", "1.1.1.1"),
            ("both.test", "AAAA", "2606:4700::1"),
            ("both.test", "A", "1.0.0.1"),
            ("mail-only.test", "OTHER", ""),
            ("shop.test", "CNAME", "Gone.host.test"),
            ("broken.test", "FAILS", ""),
        ])
        .await;
        let dns = Dns::at(server);
        let addresses = ["1.0.0.1", "1.1.1.1", "2606:4700::1"];
        assert_eq!(
            dns.addresses("both.test").await,
            Answer::Addresses(addresses.map(|a| a.parse().unwrap()).to_vec())
        );
        for name in ["mail-only.test", "missing.test"] {
            let nothing = Answer::Nothing { alias: None };
            assert_eq!(dns.addresses(name).await, nothing, "{name}");
        }
        assert_eq!(
            dns.addresses("shop.test").await,
            Answer::Nothing {
                alias: Some("gone.host.test".into())
            }
        );
        let answer = dns.addresses("broken.test").await;
        assert!(matches!(answer, Answer::Failed(_)), "{answer:?}");
    }
}
