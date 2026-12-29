//! Which addresses a server may lead toolweir to with the URLs of its login. One at a public
//! address may name public addresses only; else it could use toolweir to reach what only this
//! machine or its network can.
//!
//! An IP literal is checked before a request, a host name by what it resolves to for the
//! very connection that is made. A request that goes through an HTTP proxy is the
//! exception: the proxy looks the name up again and connects, so there the check is what
//! the name resolves to here, if anything. The browser that opens the authorization URL is
//! the same case.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures::future::BoxFuture;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

use crate::http::{builder, describe};

pub(crate) const NOT_PUBLIC: &str = "not at a public address, though the server is";
/// How long a look ahead at a name may take. Behind a proxy there may be no DNS at all.
const LOOK_AHEAD: Duration = Duration::from_secs(2);

type Lookup = dyn Fn(String) -> BoxFuture<'static, io::Result<Vec<IpAddr>>> + Send + Sync;

/// How host names are looked up, and which addresses are public.
#[derive(Clone)]
pub(crate) struct Net {
    lookup: Arc<Lookup>,
    is_public: fn(IpAddr) -> bool,
}

impl Default for Net {
    fn default() -> Self {
        let lookup = |name: String| -> BoxFuture<'static, _> {
            Box::pin(async move {
                let found = tokio::net::lookup_host((name, 0)).await?;
                Ok(found.map(|addr| addr.ip()).collect())
            })
        };
        Self {
            lookup: Arc::new(lookup),
            is_public,
        }
    }
}

impl fmt::Debug for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Net").finish_non_exhaustive()
    }
}

impl Net {
    /// Whether the host of `url` is a public address; `None` when it is a name.
    fn literal(&self, url: &Url) -> Option<bool> {
        match url.host()? {
            Host::Ipv4(ip) => Some((self.is_public)(ip.into())),
            Host::Ipv6(ip) => Some((self.is_public)(ip.into())),
            Host::Domain(_) => None,
        }
    }

    fn resolver(&self, url: &Url, rule: Rule) -> Resolver {
        Resolver {
            net: self.clone(),
            host: url.host_str().unwrap_or_default().to_owned(),
            rule,
        }
    }
}

/// What the endpoints of one login may be.
pub(crate) struct Gate {
    net: Net,
    timeout: Duration,
    /// Set when the server is not at a public address itself: goes anywhere.
    open: Option<reqwest::Client>,
}

impl Gate {
    pub(crate) fn new(net: &Net, timeout: Duration, open: Option<reqwest::Client>) -> Self {
        Self {
            net: net.clone(),
            timeout,
            open,
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Refuses a `url` known ahead not to be at a public address. A name that cannot be
    /// looked up here passes: a proxy may know it, and without one no connection is made.
    pub(crate) async fn check(&self, url: &Url) -> Result<(), String> {
        if self.is_open() {
            return Ok(());
        }
        let public = match (self.net.literal(url), url.host_str()) {
            (Some(public), _) => public,
            (None, Some(name)) => {
                let limit = self.timeout.min(LOOK_AHEAD);
                match tokio::time::timeout(limit, (self.net.lookup)(name.to_owned())).await {
                    Ok(Ok(found)) => found.is_empty() || found.into_iter().any(self.net.is_public),
                    _ => true,
                }
            }
            (None, None) => false,
        };
        if public {
            Ok(())
        } else {
            Err(NOT_PUBLIC.to_owned())
        }
    }

    /// A client for requests to the host of `url`, and to no other.
    pub(crate) fn client(&self, url: &Url) -> Result<reqwest::Client, String> {
        if let Some(open) = &self.open {
            return Ok(open.clone());
        }
        if self.net.literal(url) == Some(false) {
            return Err(NOT_PUBLIC.to_owned());
        }
        self.guarded(url).build().map_err(|err| describe(&err))
    }

    fn guarded(&self, url: &Url) -> reqwest::ClientBuilder {
        builder(url, self.timeout).dns_resolver(self.net.resolver(url, Rule::PublicOnly))
    }
}

/// The first contact with a configured server, which shows where it is.
pub(crate) struct Contact {
    net: Net,
    timeout: Duration,
    literal: Option<bool>,
    found: Arc<OnceLock<bool>>,
    pub(crate) http: reqwest::Client,
}

impl Contact {
    pub(crate) fn new(net: &Net, url: &Url, timeout: Duration) -> Result<Self, String> {
        Self::with(net, url, timeout, builder(url, timeout))
    }

    fn with(
        net: &Net,
        url: &Url,
        timeout: Duration,
        builder: reqwest::ClientBuilder,
    ) -> Result<Self, String> {
        let found = Arc::new(OnceLock::new());
        let resolver = net.resolver(url, Rule::Note(found.clone()));
        Ok(Self {
            net: net.clone(),
            timeout,
            literal: net.literal(url),
            found,
            http: builder
                .dns_resolver(resolver)
                .build()
                .map_err(|err| describe(&err))?,
        })
    }

    /// To be asked once the server answered: by then the address its name resolved to has
    /// proved to be its own. A server whose address stayed unknown, because a proxy
    /// connected to it, counts as public.
    pub(crate) fn gate(self) -> Gate {
        let public = self.literal.or(self.found.get().copied()).unwrap_or(true);
        Gate {
            net: self.net,
            timeout: self.timeout,
            open: (!public).then_some(self.http),
        }
    }
}

#[derive(Clone)]
enum Rule {
    /// Connects to public addresses only.
    PublicOnly,
    /// Connects to any, and notes whether one of them was public.
    Note(Arc<OnceLock<bool>>),
}

/// Looks names up for a client that sends requests to `host` only. Any other name is that
/// of the proxy in front of it, which the user chose.
#[derive(Clone)]
struct Resolver {
    net: Net,
    host: String,
    rule: Rule,
}

impl Resolver {
    async fn addresses(self, name: String) -> io::Result<Vec<IpAddr>> {
        let mut found = (self.net.lookup)(name.clone()).await?;
        if name != self.host || found.is_empty() {
            return Ok(found);
        }
        match self.rule {
            Rule::PublicOnly => {
                found.retain(|ip| (self.net.is_public)(*ip));
                if found.is_empty() {
                    return Err(io::Error::other(NOT_PUBLIC));
                }
            }
            Rule::Note(public) => {
                // The first lookup is the one the request connects with.
                let _ = public.set(found.iter().any(|ip| (self.net.is_public)(*ip)));
            }
        }
        Ok(found)
    }
}

impl Resolve for Resolver {
    fn resolve(&self, name: Name) -> Resolving {
        let found = self.clone().addresses(name.as_str().to_owned());
        Box::pin(async move {
            // reqwest puts the port of the URL in place of 0.
            let addrs = found.await?.into_iter().map(|ip| SocketAddr::new(ip, 0));
            Ok(Box::new(addrs) as Addrs)
        })
    }
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => match embedded_v4(ip) {
            Some(ip) => is_public_v4(ip),
            // Global unicast; leaves out unique-local, link-local, and multicast.
            None => ip.segments()[0] & 0xe000 == 0x2000,
        },
    }
}

/// 198.18.0.0/15 counts as public: local proxies that answer every name with an address of
/// that range would otherwise block every login.
fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let is_cgnat = a == 100 && (64..128).contains(&b);
    let is_protocol_assignment = (a, b, c) == (192, 0, 0);
    let is_reserved = a == 0 || a >= 224;
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || is_cgnat
        || is_protocol_assignment
        || is_reserved)
}

/// The IPv4 address a connection to `ip` may end at: IPv4-mapped, IPv4-compatible (`::1`
/// and `::` look like one), NAT64, and 6to4.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let (high, low) = match ip.segments() {
        [0, 0, 0, 0, 0, 0 | 0xffff, high, low] => (high, low),
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => (high, low),
        [0x2002, high, low, ..] => (high, low),
        _ => return None,
    };
    let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
    Some(Ipv4Addr::new(a, b, c, d))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, dead_code)]
#[path = "../tests/fixtures/mod.rs"]
mod fixtures;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::cell::RefCell;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    use tempfile::TempDir;
    use tw_model::ServerName;
    use tw_secrets::{Keyring, Scrubber, SecretsFile, Vault};

    use super::fixtures::{FakeHttp, browse};
    use super::*;
    use crate::{SendError, ServersFile, Upstream};

    const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const INSIDE: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
    const TIMEOUT: Duration = Duration::from_secs(2);

    /// A network where 127.0.0.1, which the fake server is at, is public and nothing else.
    /// A name resolves to the next of `answers`, and to the last one from then on.
    fn net(answers: &[IpAddr]) -> Net {
        let left = Mutex::new(answers.to_vec());
        Net {
            lookup: Arc::new(move |_| {
                let mut left = left.lock().unwrap();
                let next = if left.len() > 1 {
                    left.remove(0)
                } else {
                    left[0]
                };
                Box::pin(async move { Ok(vec![next]) })
            }),
            is_public: |ip| ip == HERE,
        }
    }

    /// Something only this machine can reach.
    struct Victim(TcpListener);

    impl Victim {
        fn new(port: u16) -> Self {
            let listener = TcpListener::bind((INSIDE, port)).unwrap();
            listener.set_nonblocking(true).unwrap();
            Self(listener)
        }

        fn port(&self) -> u16 {
            self.0.local_addr().unwrap().port()
        }

        fn was_reached(&self) -> bool {
            self.0.accept().is_ok()
        }
    }

    struct Fixture {
        fake: FakeHttp,
        vault: Vault,
        _dir: TempDir,
    }

    impl Fixture {
        fn new(mode: &str) -> Self {
            let dir = TempDir::new().unwrap();
            let store = keyring_core::mock::Store::new().unwrap();
            Self {
                fake: FakeHttp::start(dir.path(), mode),
                vault: Vault::new(
                    Box::new(Keyring::new(store)),
                    dir.path().join("keys.lock"),
                    SecretsFile::default(),
                ),
                _dir: dir,
            }
        }

        fn port(&self) -> u16 {
            Url::parse(&self.fake.url).unwrap().port().unwrap()
        }

        fn upstream(&self, net: Net) -> Upstream {
            let text = format!(
                "[servers.notes]\ntransport = \"http\"\nurl = \"{}/mcp\"\n\
                 call_timeout_ms = 1000\n",
                self.fake.url
            );
            let mut upstream = Upstream::new(ServersFile::parse(&text).unwrap().servers);
            upstream.net = net;
            upstream
        }

        async fn login(&self, upstream: &Upstream) -> Result<(), String> {
            let mut browser = None;
            let done = upstream
                .login(&server(), &self.vault, |url| browser = Some(browse(url)))
                .await;
            if let Some(mut browser) = browser {
                browser.wait().unwrap();
            }
            done.map_err(|err| err.reason)
        }
    }

    fn server() -> ServerName {
        ServerName::parse("notes").unwrap()
    }

    #[tokio::test]
    async fn a_public_server_names_no_address_that_is_not() {
        for (word, what) in [
            ("resource-at", "resource metadata"),
            ("issuer-at", "authorization server"),
            ("authorize-at", "authorization"),
            ("token-at", "token"),
            ("register-at", "registration"),
        ] {
            for host in ["[::1]", "localhost"] {
                let victim = Victim::new(0);
                let mode = format!("{word}=http://{host}:{}/x", victim.port());
                let fixture = Fixture::new(&mode);

                let done = fixture.login(&fixture.upstream(net(&[INSIDE]))).await;

                let reason = format!("the {what} URL is {NOT_PUBLIC}");
                assert_eq!(done, Err(reason), "{mode}");
                assert!(!victim.was_reached(), "{mode}");
                assert_eq!(fixture.fake.count("/token"), 0, "{mode}");
            }
        }
    }

    #[tokio::test]
    async fn a_server_that_is_not_public_names_any_address() {
        let victim = Victim::new(0);
        let fixture = Fixture::new(&format!("register-at=http://[::1]:{}/x", victim.port()));

        let done = fixture.login(&fixture.upstream(Net::default())).await;

        let reason = done.unwrap_err();
        assert!(reason.starts_with("registration: timed out"), "{reason}");
        assert!(victim.was_reached());
    }

    #[tokio::test]
    async fn a_name_that_moves_inside_is_not_followed_by_a_refresh() {
        for answers in [&[INSIDE][..], &[HERE, INSIDE]] {
            let fixture = Fixture::new("");
            let port = fixture.port();
            let victim = Victim::new(port);
            let words = format!("expires=0 token-at=http://localhost:{port}/token");
            fixture.fake.set_mode(&words);
            fixture
                .login(&fixture.upstream(net(&[HERE])))
                .await
                .unwrap();

            let moved = fixture.upstream(net(answers));
            let scrubber = RefCell::new(Scrubber::default());
            let got = moved.connect(&server(), &fixture.vault, &scrubber).await;

            let Err(SendError::NotSent(reason)) = got.map(|_| ()) else {
                panic!("not refused");
            };
            assert!(
                reason.contains("the login was not refreshed: token endpoint: ")
                    && reason.ends_with(NOT_PUBLIC),
                "{reason}"
            );
            assert!(!victim.was_reached());
            assert_eq!(fixture.fake.count("/token"), 1);
        }
    }

    #[tokio::test]
    async fn a_name_is_held_to_what_it_resolves_to_for_the_connection() {
        let victim = Victim::new(0);
        let url = Url::parse(&format!("http://as.example:{}/", victim.port())).unwrap();
        let gate = Gate::new(&net(&[HERE, INSIDE]), TIMEOUT, None);

        assert_eq!(gate.check(&url).await, Ok(()));
        let request = gate.client(&url).unwrap().get(url);
        let sent = request.timeout(TIMEOUT).send().await;

        let reason = describe(&sent.unwrap_err());
        assert!(reason.ends_with(NOT_PUBLIC), "{reason}");
        assert!(!victim.was_reached());
    }

    #[tokio::test]
    async fn where_a_server_is_shows_at_the_first_contact() {
        for (answer, open) in [(HERE, false), (INSIDE, true)] {
            let listener = TcpListener::bind((answer, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let url = Url::parse(&format!("http://mcp.example:{port}/")).unwrap();
            let contact = Contact::new(&net(&[answer]), &url, TIMEOUT).unwrap();
            let answered = std::thread::spawn(move || answer_once(&listener));

            contact.http.get(url).send().await.unwrap();

            answered.join().unwrap();
            assert_eq!(contact.gate().is_open(), open, "{answer}");
        }
    }

    /// Answers one request with 200; its first line.
    fn answer_once(listener: &TcpListener) -> String {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0; 4096];
        let read = stream.read(&mut request).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .unwrap();
        let request = String::from_utf8_lossy(&request[..read]);
        request.lines().next().unwrap().to_owned()
    }

    #[tokio::test]
    async fn a_proxy_may_be_inside_and_does_not_make_the_server_so() {
        let listener = TcpListener::bind((INSIDE, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = || reqwest::Proxy::all(format!("http://proxy.internal:{port}")).unwrap();
        let answered = std::thread::spawn(move || [(); 2].map(|()| answer_once(&listener)));
        let net = net(&[INSIDE]);
        let url = Url::parse("http://mcp.example/").unwrap();

        let through = builder(&url, TIMEOUT).proxy(proxy());
        let contact = Contact::with(&net, &url, TIMEOUT, through).unwrap();
        contact.http.get(url.clone()).send().await.unwrap();
        let gate = contact.gate();
        assert!(!gate.is_open());
        let guarded = gate.guarded(&url).proxy(proxy()).build().unwrap();
        guarded.get(url).send().await.unwrap();

        assert_eq!(
            answered.join().unwrap(),
            ["GET http://mcp.example/ HTTP/1.1"; 2]
        );
    }

    #[tokio::test]
    async fn a_name_only_a_proxy_can_look_up_passes_the_check() {
        let net = Net {
            lookup: Arc::new(|_| Box::pin(async { Err(io::Error::other("no DNS here")) })),
            is_public,
        };
        let url = Url::parse("https://as.example/").unwrap();

        assert_eq!(Gate::new(&net, TIMEOUT, None).check(&url).await, Ok(()));
    }

    #[test]
    fn addresses_only_this_machine_or_its_network_can_reach_are_not_public() {
        let inside = [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.8.9.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.192",
            "192.168.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ];
        let outside = [
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "223.255.255.255",
            "::ffff:1.1.1.1",
            "64:ff9b::101:101",
            "2606:4700:4700::1111",
        ];
        let public = |ip: &&str| is_public(ip.parse().unwrap());

        assert_eq!(inside.iter().filter(|ip| public(ip)).count(), 0);
        assert_eq!(outside.iter().filter(|ip| !public(ip)).count(), 0);
    }
}
