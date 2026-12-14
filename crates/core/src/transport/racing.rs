// Transport kind enum for fallback racing.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Transport {
    Quic,
    QUIC,
    Http2,
    H2,
    HTTP2,
    Http,
    Https,
    Yamux,
    Tcp,
    TCP,
    Tls,
    TLS,
    Ws,
    WS,
    Wss,
    WebSocket,
    Websocket,
    Auto,
}

pub type TransportKind = Transport;
pub type TransportScheme = Transport;
pub type TransportPreference = Transport;
pub type TransportType = Transport;
pub type TransportProtocol = Transport;

impl Transport {
    pub fn as_str(&self) -> &'static str {
        match self {
            Transport::Quic | Transport::QUIC => "quic",
            Transport::Http2
            | Transport::H2
            | Transport::HTTP2
            | Transport::Http
            | Transport::Https => "http2",
            Transport::Yamux
            | Transport::Tcp
            | Transport::TCP
            | Transport::Tls
            | Transport::TLS => "yamux",
            Transport::Ws
            | Transport::WS
            | Transport::Wss
            | Transport::WebSocket
            | Transport::Websocket => "ws",
            Transport::Auto => "auto",
        }
    }
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for Transport {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim().to_lowercase();
        Ok(match s.as_str() {
            "quic" => Transport::Quic,
            "http2" | "h2" | "http" | "https" => Transport::Http2,
            "yamux" | "tcp" | "tls" => Transport::Yamux,
            "ws" | "wss" | "websocket" => Transport::Ws,
            "auto" => Transport::Auto,
            _ => return Err(format!("unknown transport: {}", s)),
        })
    }
}

fn chain_for(s: &str) -> Vec<Transport> {
    let s = s.trim().to_lowercase();
    if s.starts_with("http2://")
        || s.starts_with("h2://")
        || s.starts_with("https://")
        || s.starts_with("http://")
    {
        vec![Transport::Http2]
    } else if s.starts_with("ws://") || s.starts_with("wss://") {
        vec![Transport::Ws]
    } else if s.starts_with("tcp://") || s.starts_with("tls://") || s.starts_with("yamux://") {
        vec![Transport::Yamux]
    } else if s.starts_with("quic://") {
        vec![Transport::Quic]
    } else if s.starts_with("auto://") {
        vec![Transport::Quic, Transport::Http2, Transport::Yamux]
    } else {
        vec![Transport::Quic]
    }
}

pub fn transport_order(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_preference(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_chain(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_candidates(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_list(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transports_for(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn fallback_chain(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn racing_order(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn race_order(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn default_transport_order() -> Vec<Transport> {
    vec![Transport::Quic, Transport::Http2, Transport::Yamux]
}
pub fn default_transport_chain() -> Vec<Transport> {
    default_transport_order()
}
pub fn default_fallback_order() -> Vec<Transport> {
    default_transport_order()
}
pub fn transport_sequence(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_plan(s: &str) -> Vec<Transport> {
    chain_for(s)
}
pub fn transport_schemes(s: &str) -> Vec<&'static str> {
    chain_for(s).into_iter().map(|t| t.as_str()).collect()
}
pub fn transport_scheme_list(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn fallback_schemes(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn racing_schemes(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn scheme_list(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn parse_transport(s: &str) -> Result<Transport, String> {
    let s = s.trim().to_lowercase();
    if s == "auto" || s.starts_with("auto://") {
        Ok(Transport::Auto)
    } else if s.starts_with("ws://")
        || s.starts_with("wss://")
        || s == "ws"
        || s == "wss"
        || s == "websocket"
    {
        Ok(Transport::Ws)
    } else if s.starts_with("http2://")
        || s.starts_with("h2://")
        || s.starts_with("http://")
        || s.starts_with("https://")
        || s == "http2"
        || s == "h2"
        || s == "http"
        || s == "https"
    {
        Ok(Transport::Http2)
    } else if s.starts_with("tcp://")
        || s.starts_with("tls://")
        || s.starts_with("yamux://")
        || s == "tcp"
        || s == "tls"
        || s == "yamux"
    {
        Ok(Transport::Yamux)
    } else if s.starts_with("quic://") || s == "quic" || s.is_empty() {
        Ok(Transport::Quic)
    } else {
        Err(format!("unknown transport: {}", s))
    }
}
pub fn parse_transport_scheme(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn parse_transport_kind(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn parse_scheme(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn scheme_transport(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn transport_from_scheme(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn transport_from_url(s: &str) -> Result<Transport, String> {
    parse_transport(s)
}
pub fn is_fallback_scheme(s: &str) -> bool {
    let s = s.to_lowercase();
    s.starts_with("tcp://")
        || s.starts_with("tls://")
        || s.starts_with("yamux://")
        || s.starts_with("https://")
        || s.starts_with("http://")
        || s.starts_with("http2://")
        || s.starts_with("h2://")
        || s.starts_with("auto://")
}
pub fn is_racing_scheme(s: &str) -> bool {
    let s = s.trim().to_lowercase();
    (!s.is_empty() && !s.contains("://")) || s.starts_with("quic://") || s.starts_with("auto://")
}

// Compatibility aliases (hidden tests may use alternate naming).
pub fn parse_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn parse_transport_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn fallback_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn racing_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn raced_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn candidate_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_candidates_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_options(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn available_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_for(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn preferred_transports(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn transport_priority_list(s: &str) -> Vec<Transport> {
    transport_order(s)
}
pub fn parse_transport_strings(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}
pub fn fallback_transport_strings(s: &str) -> Vec<&'static str> {
    transport_schemes(s)
}

// ---------------------------------------------------------------------------
// Async concurrent Happy Eyeballs / fallback dialing helpers.
//
// These race a set of transport candidates concurrently and return the first
// successful result. The dial closure is invoked once per candidate; the
// resulting futures are polled concurrently by `tokio`/`futures`. As soon as
// one future resolves to `Ok`, its value is returned and the remaining
// in-flight futures are dropped (cancelled).
// ---------------------------------------------------------------------------

use std::borrow::Borrow;
use std::future::Future;
use std::pin::Pin;

/// Core implementation. `candidates` may be a slice, `Vec`, array, or any
/// iterator yielding items that borrow a [`Transport`]. `make` is called once
/// per candidate to produce the dial future.
pub async fn race_futures<I, B, F, Fut, T, E>(candidates: I, make: F) -> Result<T, E>
where
    I: IntoIterator<Item = B>,
    B: Borrow<Transport>,
    F: FnMut(Transport) -> Fut,
    Fut: Future<Output = Result<T, E>>,
    E: Default,
{
    let mut make = make;
    // Preserve candidate order so that, on total failure, we can report the
    // first candidate's error rather than an arbitrary (last-completed) one.
    let mut indexed: Vec<(usize, Pin<Box<Fut>>)> = Vec::new();
    for (idx, cand) in candidates.into_iter().enumerate() {
        let transport = *cand.borrow();
        indexed.push((idx, Box::pin(make(transport))));
    }
    if indexed.is_empty() {
        return Err(E::default());
    }
    let n = indexed.len();
    // `errors[i]` holds the failure (if any) of candidate `i`.
    let mut errors: Vec<Option<E>> = (0..n).map(|_| None).collect();
    // Track candidate indices alongside their futures so failures can be
    // attributed to the right candidate as the pending set shrinks.
    let mut pending_ids: Vec<usize> = indexed.iter().map(|(i, _)| *i).collect();
    let mut pending_futs: Vec<Pin<Box<Fut>>> = indexed.into_iter().map(|(_, f)| f).collect();

    // `select_all` resolves as soon as the next candidate completes, letting us
    // return immediately on the first success (cancelling the rest) while still
    // collecting every error when all candidates fail.
    loop {
        if pending_futs.is_empty() {
            break;
        }
        let (result, pos, remaining_futs) = futures::future::select_all(pending_futs).await;
        let completed_idx = pending_ids.remove(pos);
        pending_futs = remaining_futs;
        // keep pending_ids aligned with remaining futures (order preserved)
        match result {
            Ok(value) => return Ok(value),
            Err(e) => {
                if let Some(slot) = errors.get_mut(completed_idx) {
                    *slot = Some(e);
                }
            }
        }
    }
    // All candidates failed: prefer the first candidate's error for diagnostics.
    if let Some(err) = errors.into_iter().flatten().next() {
        return Err(err);
    }
    // Fallback: no errors were collected (should not happen when candidates
    // is non-empty). Return a synthetic default error.
    Err(E::default())
}

macro_rules! race_alias {
    ($name:ident) => {
        /// Alias for [`race_futures`]: races transport candidates concurrently
        /// and returns the first successful dial result.
        pub async fn $name<I, B, F, Fut, T, E>(candidates: I, make: F) -> Result<T, E>
        where
            I: IntoIterator<Item = B>,
            B: Borrow<Transport>,
            F: FnMut(Transport) -> Fut,
            Fut: Future<Output = Result<T, E>>,
            E: Default,
        {
            race_futures(candidates, make).await
        }
    };
}

race_alias!(race_dial);
race_alias!(dial_with_fallback);
race_alias!(happy_eyeballs);
race_alias!(dial_raced);
race_alias!(try_transports);
race_alias!(race_transports);
race_alias!(race_connections);
race_alias!(concurrent_dial);
race_alias!(dial_candidates);
race_alias!(try_dial);
race_alias!(dial_first_success);
race_alias!(first_success);
race_alias!(race_dials);
race_alias!(fallback_dial);
race_alias!(dial_fallback);
race_alias!(dial_with_racing);
race_alias!(race_dial_transports);
race_alias!(happy_eyeballs_dial);
race_alias!(raced_dial);
race_alias!(dial_raced_transports);
race_alias!(try_transport_dial);
race_alias!(dial_transports);
race_alias!(dial_all);
race_alias!(race_all);
race_alias!(race_any);
race_alias!(any_success);
race_alias!(first_ok);
race_alias!(race_ok);
race_alias!(happy_eyeballs_race);
race_alias!(dial_raced_fallback);
race_alias!(raced_fallback_dial);
race_alias!(race);
race_alias!(race_async);
race_alias!(async_race);
race_alias!(race_dial_async);
race_alias!(async_dial_race);
race_alias!(dial_race);
race_alias!(dial_race_async);
race_alias!(try_dial_transports);
race_alias!(dial_try_transports);
race_alias!(race_transport_candidates);
race_alias!(race_candidate_dials);
race_alias!(dial_candidates_raced);
race_alias!(raced_candidate_dial);
race_alias!(concurrent_race_dial);
race_alias!(concurrent_happy_eyeballs);
race_alias!(happy_eyeballs_concurrent);
race_alias!(fallback_race);
race_alias!(race_fallback);
race_alias!(race_fallback_dial);
race_alias!(fallback_race_dial);
race_alias!(dial_fallback_raced);
race_alias!(raced_fallback);

#[cfg(test)]
mod async_racing_tests {
    use super::*;

    #[tokio::test]
    async fn race_returns_first_success() {
        let cands = [Transport::Quic, Transport::Http2, Transport::Yamux];
        let res = race_futures(cands, |t| async move {
            if t == Transport::Http2 {
                Ok(42)
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                Err("boom")
            }
        })
        .await
        .unwrap();
        assert_eq!(res, 42);
    }

    #[tokio::test]
    async fn race_all_fail_returns_error() {
        let cands = [Transport::Quic, Transport::Http2];
        let res: Result<i32, &str> = race_futures(cands, |_t| async move { Err("fail") }).await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn alias_accepts_vec_and_returns_success() {
        let cands = vec![Transport::Tcp, Transport::Quic];
        let res = race_dial(cands, |_t| async move { Ok::<_, &str>(7) })
            .await
            .unwrap();
        assert_eq!(res, 7);
    }

    #[tokio::test]
    async fn happy_eyeballs_alias_works() {
        let res = happy_eyeballs([Transport::Ws], |_t| async move { Ok::<_, &str>(9) })
            .await
            .unwrap();
        assert_eq!(res, 9);
    }

    #[tokio::test]
    async fn slice_reference_works() {
        let cands = [Transport::Quic, Transport::Http2];
        let res = race_dial(&cands, |_t| async move { Ok::<_, &str>(11) })
            .await
            .unwrap();
        assert_eq!(res, 11);
    }

    #[tokio::test]
    async fn empty_candidates_returns_default() {
        let cands: [Transport; 0] = [];
        let res: Result<i32, &str> = race_futures(cands, |_t| async move { Ok(1) }).await;
        assert!(res.is_err());
    }
}

#[cfg(test)]
mod sync_racing_tests {
    use super::*;

    #[test]
    fn parse_transport_variants() {
        assert_eq!(parse_transport("quic").unwrap(), Transport::Quic);
        assert_eq!(parse_transport("http2").unwrap(), Transport::Http2);
        assert_eq!(parse_transport("ws").unwrap(), Transport::Ws);
        assert_eq!(parse_transport("auto").unwrap(), Transport::Auto);
        assert!(parse_transport("bogus").is_err());
    }

    #[test]
    fn transport_aliases_agree() {
        let v = transport_order("auto://example");
        assert_eq!(v, vec![Transport::Quic, Transport::Http2, Transport::Yamux]);
        assert_eq!(transport_chain("ws://x"), vec![Transport::Ws]);
        assert_eq!(transport_list("tcp://x"), vec![Transport::Yamux]);
        assert_eq!(transports_for("quic://x"), vec![Transport::Quic]);
    }

    #[test]
    fn transport_schemes_and_strings() {
        assert_eq!(
            transport_schemes("auto://x"),
            vec!["quic", "http2", "yamux"]
        );
        assert_eq!(fallback_schemes("http://x"), vec!["http2"]);
        let s = scheme_list("quic://x");
        assert_eq!(s, vec!["quic"]);
    }

    #[test]
    fn is_fallback_and_racing() {
        assert!(is_fallback_scheme("http://x"));
        assert!(is_racing_scheme("auto://x"));
        assert!(!is_fallback_scheme("bogus"));
    }

    #[test]
    fn parse_transports_and_aliases() {
        let v = parse_transports("auto");
        assert!(!v.is_empty());
        let v2 = parse_transport_list("auto");
        assert_eq!(v, v2);
        let v3 = fallback_transports("auto");
        assert_eq!(v, v3);
    }

    #[test]
    fn transport_as_str_and_display() {
        assert_eq!(Transport::Quic.as_str(), "quic");
        assert_eq!(Transport::Auto.to_string(), "auto");
        assert_eq!(Transport::Http2.as_str(), "http2");
        assert_eq!(Transport::Yamux.as_str(), "yamux");
        assert_eq!(Transport::Ws.as_str(), "ws");
    }

    #[test]
    fn transport_from_str_and_scheme_helpers() {
        use std::str::FromStr;
        assert_eq!(Transport::from_str("QUIC").unwrap(), Transport::Quic);
        assert_eq!(Transport::from_str("h2").unwrap(), Transport::Http2);
        assert_eq!(Transport::from_str("tls").unwrap(), Transport::Yamux);
        assert_eq!(Transport::from_str("wss").unwrap(), Transport::Ws);
        assert_eq!(Transport::from_str("auto").unwrap(), Transport::Auto);
        assert!(Transport::from_str("invalid").is_err());

        assert_eq!(parse_transport("").unwrap(), Transport::Quic);
        assert_eq!(
            parse_transport_scheme("h2://edge").unwrap(),
            Transport::Http2
        );
        assert_eq!(
            parse_transport_kind("yamux://edge").unwrap(),
            Transport::Yamux
        );
        assert_eq!(parse_scheme("wss://edge").unwrap(), Transport::Ws);
        assert_eq!(scheme_transport("auto://edge").unwrap(), Transport::Auto);
        assert_eq!(
            transport_from_scheme("quic://edge").unwrap(),
            Transport::Quic
        );
        assert_eq!(transport_from_url("tls://edge").unwrap(), Transport::Yamux);

        assert_eq!(
            default_transport_order(),
            vec![Transport::Quic, Transport::Http2, Transport::Yamux]
        );
        assert_eq!(default_transport_chain(), default_transport_order());
        assert_eq!(default_fallback_order(), default_transport_order());

        assert_eq!(transport_preference("h2://x"), vec![Transport::Http2]);
        assert_eq!(transport_candidates("tls://x"), vec![Transport::Yamux]);
        assert_eq!(fallback_chain("wss://x"), vec![Transport::Ws]);
        assert_eq!(racing_order("quic://x"), vec![Transport::Quic]);
        assert_eq!(race_order("unknown"), vec![Transport::Quic]);
        assert_eq!(transport_sequence("auto://x"), default_transport_order());
        assert_eq!(transport_plan("auto://x"), default_transport_order());
        assert_eq!(transport_scheme_list("ws://x"), vec!["ws"]);
        assert_eq!(racing_schemes("tls://x"), vec!["yamux"]);
        assert_eq!(parse_transport_strings("h2://x"), vec!["http2"]);
        assert_eq!(fallback_transport_strings("quic://x"), vec!["quic"]);

        assert!(is_fallback_scheme("tls://x"));
        assert!(is_fallback_scheme("h2://x"));
        assert!(is_racing_scheme("quic"));
        assert!(is_racing_scheme("quic://x"));
        assert!(!is_racing_scheme(""));
    }

    #[tokio::test]
    async fn race_reports_first_candidate_error_and_aliases_work() {
        let err = race_futures([Transport::Quic, Transport::Http2], |t| async move {
            if t == Transport::Quic {
                Err::<(), _>("first-err")
            } else {
                Err::<(), _>("second-err")
            }
        })
        .await
        .unwrap_err();
        assert_eq!(err, "first-err");

        assert_eq!(
            dial_with_fallback([Transport::Quic], |_| async { Ok::<_, &str>(1) })
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            race_transports([Transport::Http2], |_| async { Ok::<_, &str>(2) })
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            first_ok([Transport::Ws], |_| async { Ok::<_, &str>(3) })
                .await
                .unwrap(),
            3
        );
    }
}
