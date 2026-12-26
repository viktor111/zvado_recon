//! A web server that stands in for the sources, and a directory to write
//! in, for tests.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::proto::op::{Message, ResponseCode};
use hickory_resolver::proto::rr::rdata::{A, AAAA, CNAME};
use hickory_resolver::proto::rr::{Name, RData, Record};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::Sources;
use crate::dns::Dns;
use crate::http::Settings;
use crate::sources::Endpoints;

/// Patient enough for a busy machine, and one retry.
pub fn settings() -> Settings {
    Settings {
        timeout: Duration::from_secs(20),
        retries: 1,
    }
}

/// Where the sources are when `server` stands in for them.
pub fn endpoints(server: &Server) -> Endpoints {
    Endpoints {
        internetdb: server.url("/internetdb"),
        cvedb: server.url("/cvedb"),
        epss: server.url("/epss"),
        kev: vec![server.url("/kev"), server.url("/kev-copy")],
        ripestat: server.url("/ripestat"),
        crtsh: server.url("/crtsh"),
        certspotter: server.url("/certspotter"),
        osv: server.url("/osv"),
    }
}

/// All sources, asked at `server`.
pub fn sources(server: &Server, cache_dir: Option<&Path>) -> Sources {
    Sources::new(&endpoints(server), settings(), cache_dir).unwrap()
}

/// The same, with the DNS asked at `name_server`.
pub fn sources_with_dns(server: &Server, name_server: SocketAddr) -> Sources {
    Sources {
        dns: Dns::at(name_server),
        ..sources(server, None)
    }
}

/// Answers DNS questions on a local port until the test ends, from
/// `records`: each a name, the type of a record there (`A`, `AAAA` or
/// `CNAME`) and what the record says. A name that is not among them does not
/// exist. One with a record of the made-up type `FAILS` gets an error.
pub async fn name_server(records: &[(&str, &str, &str)]) -> SocketAddr {
    let records: Vec<(String, String, String)> = records
        .iter()
        .map(|(name, kind, value)| (name.to_string(), kind.to_string(), value.to_string()))
        .collect();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let Ok(query) = Message::from_vec(&buffer[..length]) else {
                continue;
            };
            let mut answer = Message::response(query.metadata.id, query.metadata.op_code);
            answer.metadata.recursion_desired = query.metadata.recursion_desired;
            answer.metadata.recursion_available = true;
            for question in &query.queries {
                let name = question.name().to_ascii();
                let name = name.trim_end_matches('.').to_lowercase();
                let kind = question.query_type().to_string();
                answer.add_query(question.clone());
                let known: Vec<_> = records.iter().filter(|record| record.0 == name).collect();
                if known.is_empty() {
                    answer.metadata.response_code = ResponseCode::NXDomain;
                } else if known.iter().any(|record| record.1 == "FAILS") {
                    answer.metadata.response_code = ResponseCode::ServFail;
                }
                for (_, _, value) in known.iter().filter(|record| record.1 == kind) {
                    let data = match value.parse::<IpAddr>() {
                        Ok(IpAddr::V4(address)) => RData::A(A(address)),
                        Ok(IpAddr::V6(address)) => RData::AAAA(AAAA(address)),
                        Err(_) => RData::CNAME(CNAME(Name::from_ascii(value).unwrap())),
                    };
                    answer.add_answer(Record::from_rdata(question.name().clone(), 60, data));
                }
            }
            let _ = socket.send_to(&answer.to_vec().unwrap(), from).await;
        }
    });
    address
}

#[derive(Clone)]
struct Answer {
    /// 0 for never answering.
    status: u16,
    headers: String,
    body: String,
}

#[derive(Default)]
struct State {
    /// What is answered at each path, in turn. The last answer stays.
    answers: HashMap<String, VecDeque<Answer>>,
    /// What is answered at a path to a question that has some text in it.
    /// Comes before the others.
    about: Vec<(String, String, Answer)>,
    asked: HashMap<String, usize>,
}

/// A web server on this machine. A path that it was given no answer for is
/// one that the source knows nothing of.
pub struct Server {
    base: String,
    state: Arc<Mutex<State>>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    pub async fn start() -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, shared.clone()));
            }
        });
        Server { base, state, task }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// Adds an answer to those that requests for `path` get in turn. The
    /// query of a request does not count.
    pub fn answer(&self, path: &str, status: u16, body: &str) {
        self.answer_with(path, status, "", body);
    }

    pub fn answer_with(&self, path: &str, status: u16, headers: &str, body: &str) {
        let answer = Answer {
            status,
            headers: headers.to_string(),
            body: body.to_string(),
        };
        let mut state = self.state.lock().unwrap();
        state
            .answers
            .entry(path.to_string())
            .or_default()
            .push_back(answer);
    }

    /// Answers questions sent to `path` that have `text` in them.
    pub fn answer_about(&self, path: &str, text: &str, status: u16, body: &str) {
        let answer = Answer {
            status,
            headers: String::new(),
            body: body.to_string(),
        };
        let mut state = self.state.lock().unwrap();
        state.about.insert(0, (path.into(), text.into(), answer));
    }

    /// Makes this the one answer at `path`.
    pub fn replace(&self, path: &str, status: u16, body: &str) {
        self.state.lock().unwrap().answers.remove(path);
        self.answer(path, status, body);
    }

    /// How many requests there were for `path`.
    pub fn asked(&self, path: &str) -> usize {
        let state = self.state.lock().unwrap();
        state.asked.get(path).copied().unwrap_or(0)
    }

    /// How many requests there were in all.
    pub fn asked_in_all(&self) -> usize {
        self.state.lock().unwrap().asked.values().sum()
    }

    /// A catalog that lists `ids`.
    pub fn kev(&self, ids: &[&str]) {
        self.kev_at("/kev", ids);
    }

    pub fn kev_at(&self, path: &str, ids: &[&str]) {
        let items: Vec<String> = ids
            .iter()
            .map(|id| {
                format!(
                    r#"{{"cveID":"{id}","dateAdded":"2021-12-10","dueDate":"2021-12-24","knownRansomwareCampaignUse":"Known","requiredAction":"Apply updates."}}"#
                )
            })
            .collect();
        let body = format!(
            r#"{{"count":{},"vulnerabilities":[{}]}}"#,
            ids.len(),
            items.join(",")
        );
        self.answer(path, 200, &body);
    }

    pub fn epss(&self, scores: &[(&str, &str)]) {
        let items: Vec<String> = scores
            .iter()
            .map(|(id, epss)| format!(r#"{{"cve":"{id}","epss":"{epss}","percentile":"0.99"}}"#))
            .collect();
        self.answer(
            "/epss",
            200,
            &format!(r#"{{"data":[{}]}}"#, items.join(",")),
        );
    }

    pub fn cvedb(&self, id: &str, body: &str) {
        self.answer(&format!("/cvedb/cve/{id}"), 200, body);
    }

    /// What the server was reached at, with nothing there any more.
    pub async fn into_closed(self) -> String {
        let base = self.base.clone();
        self.task.abort();
        while TcpStream::connect(base.trim_start_matches("http://"))
            .await
            .is_ok()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        base
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(mut stream: TcpStream, state: Arc<Mutex<State>>) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => request.push(byte),
            Err(_) => return,
        }
    }
    let request = String::from_utf8_lossy(&request);
    let length = request
        .to_lowercase()
        .split_once("content-length: ")
        .and_then(|(_, after)| after.lines().next()?.parse().ok());
    let mut question = vec![0; length.unwrap_or(0)];
    if stream.read_exact(&mut question).await.is_err() {
        return;
    }
    let question = String::from_utf8_lossy(&question).into_owned();
    let target = request.split(' ').nth(1).unwrap_or_default();
    let path = target.split('?').next().unwrap_or_default().to_string();

    let answer = {
        let mut state = state.lock().unwrap();
        *state.asked.entry(path.clone()).or_default() += 1;
        let about = state
            .about
            .iter()
            .find(|(at, text, _)| *at == path && question.contains(text));
        let about = about.map(|(_, _, answer)| answer.clone());
        match state.answers.get_mut(&path) {
            _ if about.is_some() => about.unwrap(),
            Some(answers) if answers.len() > 1 => answers.pop_front().unwrap(),
            Some(answers) => answers[0].clone(),
            None => Answer {
                status: 404,
                headers: String::new(),
                body: r#"{"detail":"No information available"}"#.into(),
            },
        }
    };
    if answer.status == 0 {
        std::future::pending::<()>().await;
    }
    let response = format!(
        "HTTP/1.1 {} x\r\ncontent-length: {}\r\nconnection: close\r\n{}\r\n{}",
        answer.status,
        answer.body.len(),
        answer.headers,
        answer.body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// A directory of its own for a test, removed at the end.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> TempDir {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "zrecon-test-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir(&path).unwrap();
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
