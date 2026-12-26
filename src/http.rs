//! Asking a source over HTTP, within limits: on time, on size, on how much
//! is asked at once, and on how long a source that fails is kept trying.

use std::error::Error;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, LINK, RETRY_AFTER};
use reqwest::{Client, Response, StatusCode, redirect};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

/// Largest answer that is read, in bytes. The largest there is, the KEV
/// catalog, has 2 MiB.
const MAX_BODY: usize = 32 * 1024 * 1024;

/// Failures in a row after which a source is not asked again in this run.
/// Without this, a source that is down would cost its timeout for every
/// one of what may be hundreds of CVEs.
const GIVE_UP_AFTER: usize = 3;

/// Longest that is waited when a source says when to come back.
const MAX_WAIT: Duration = Duration::from_secs(5);

/// Time allowed for a request from which one that ran out of it is not made
/// again. Waiting as long a second time is not worth it.
const LONG: Duration = Duration::from_secs(30);

/// What the reason starts with when an answer did not come in time.
const SILENT: &str = "did not answer within";

/// Whether `error`, from an [`Api`], says that an answer did not come in time,
/// as opposed to a source that cannot be reached or refuses.
pub fn is_silence(error: &str) -> bool {
    error.contains(SILENT)
}

/// How long to wait before the first retry. Each further one waits longer
/// by as much.
const PAUSE: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// Time allowed for one request, from connecting to the last byte.
    pub timeout: Duration,
    /// Extra attempts for a request that fails in a way that may pass.
    pub retries: u32,
}

/// The client that all sources are asked with.
pub fn client() -> reqwest::Result<Client> {
    Client::builder()
        .user_agent(concat!("zrecon/", env!("CARGO_PKG_VERSION")))
        .redirect(redirect::Policy::limited(3))
        .build()
}

/// One source of answers.
pub struct Api {
    /// What the source is called in messages.
    name: &'static str,
    client: Client,
    settings: Settings,
    /// Whether a request that got no answer in time is worth making again.
    is_patient: bool,
    permits: Semaphore,
    failures: AtomicUsize,
}

/// An answer that may be one of several.
#[derive(Debug, PartialEq)]
pub struct Page<T> {
    pub content: T,
    /// Whether the source says that there is more after this.
    pub more: bool,
}

/// Why an attempt failed.
enum Failure {
    /// Another attempt would end the same way.
    Final(String),
    /// It may work later: after the given time, if the source named one.
    Passing(String, Option<Duration>),
}

/// How the Shodan APIs say that they know nothing of what was asked about.
#[derive(Deserialize)]
struct Nothing {
    #[serde(rename = "detail")]
    _detail: String,
}

impl Api {
    /// A source that is sent at most `at_once` requests at the same time.
    pub fn new(name: &'static str, client: Client, settings: Settings, at_once: usize) -> Self {
        Api {
            name,
            client,
            settings,
            is_patient: settings.timeout < LONG,
            permits: Semaphore::new(at_once),
            failures: AtomicUsize::new(0),
        }
    }

    /// Makes no request again that got no answer in time, for a source that
    /// then never gives one.
    pub fn impatient(self) -> Self {
        Api {
            is_patient: false,
            ..self
        }
    }

    /// The JSON at `url`, or `None` when the source says that it has nothing
    /// there. The error is a sentence about the source.
    pub async fn get<T: DeserializeOwned>(&self, url: &str) -> Result<Option<T>, String> {
        Ok(self.page(url).await?.map(|page| page.content))
    }

    /// Like [`Api::get`], for a source that gives its answer in pages.
    pub async fn page<T: DeserializeOwned>(&self, url: &str) -> Result<Option<Page<T>>, String> {
        self.ask(url, None).await
    }

    /// Like [`Api::get`], for a source that takes its question as JSON.
    pub async fn post<T: DeserializeOwned>(
        &self,
        url: &str,
        question: &impl Serialize,
    ) -> Result<Option<T>, String> {
        let question = serde_json::to_string(question).expect("questions serialize to JSON");
        Ok(self
            .ask(url, Some(&question))
            .await?
            .map(|page| page.content))
    }

    async fn ask<T: DeserializeOwned>(
        &self,
        url: &str,
        question: Option<&str>,
    ) -> Result<Option<Page<T>>, String> {
        let _permit = self.permits.acquire().await.expect("never closed");
        if self.failures.load(Ordering::Relaxed) >= GIVE_UP_AFTER {
            return Err(format!(
                "{} failed {GIVE_UP_AFTER} times in a row and was not asked again",
                self.name
            ));
        }
        let outcome = self.try_often(url, question).await;
        match outcome {
            Ok(_) => self.failures.store(0, Ordering::Relaxed),
            Err(_) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
            }
        }
        outcome.map_err(|reason| format!("{} {reason}", self.name))
    }

    async fn try_often<T: DeserializeOwned>(
        &self,
        url: &str,
        question: Option<&str>,
    ) -> Result<Option<Page<T>>, String> {
        let mut attempt = 0;
        loop {
            let (reason, wait) = match self.attempt(url, question).await {
                Ok(answer) => return Ok(answer),
                Err(Failure::Final(reason)) => return Err(reason),
                Err(Failure::Passing(reason, wait)) => (reason, wait),
            };
            attempt += 1;
            let wait = wait.unwrap_or(PAUSE * attempt);
            if attempt > self.settings.retries || wait > MAX_WAIT {
                return Err(reason);
            }
            tokio::time::sleep(wait).await;
        }
    }

    async fn attempt<T: DeserializeOwned>(
        &self,
        url: &str,
        question: Option<&str>,
    ) -> Result<Option<Page<T>>, Failure> {
        let request = match question {
            None => self.client.get(url),
            Some(question) => self
                .client
                .post(url)
                .header(CONTENT_TYPE, "application/json")
                .body(question.to_string()),
        };
        let mut response = request
            .timeout(self.settings.timeout)
            .send()
            .await
            .map_err(|error| self.broken(&error))?;
        let status = response.status();
        let answered = || format!("answered {status}");
        if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            return Err(Failure::Passing(answered(), retry_after(&response)));
        }
        if !status.is_success() && status != StatusCode::NOT_FOUND {
            return Err(Failure::Final(answered()));
        }

        let more = has_more(&response);
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| self.broken(&error))?
        {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(Failure::Final("answered with more than is read".into()));
            }
            body.extend_from_slice(&chunk);
        }

        if status == StatusCode::NOT_FOUND {
            // Knowing nothing and not being there look alike but for the
            // body, and only the first is an answer.
            return match serde_json::from_slice::<Nothing>(&body) {
                Ok(_) => Ok(None),
                Err(_) => Err(Failure::Final(answered())),
            };
        }
        match serde_json::from_slice(&body) {
            Ok(content) => Ok(Some(Page { content, more })),
            Err(error) => Err(Failure::Final(format!(
                "answered with something that could not be read ({error})"
            ))),
        }
    }

    fn broken(&self, error: &reqwest::Error) -> Failure {
        let reason = if error.is_timeout() {
            let seconds = self.settings.timeout.as_secs();
            let reason = format!("{SILENT} {seconds} s");
            if !self.is_patient {
                return Failure::Final(reason);
            }
            reason
        } else {
            // The outer errors only say that a request failed, and to where.
            let mut cause: &dyn Error = error;
            while let Some(source) = cause.source() {
                cause = source;
            }
            format!("could not be reached ({cause})")
        };
        Failure::Passing(reason, None)
    }
}

/// When the source says to come back, if it does so in seconds. The other
/// form, a date, is not worth reading: the wait would be too long.
fn retry_after(response: &Response) -> Option<Duration> {
    let value = response.headers().get(RETRY_AFTER)?.to_str().ok()?;
    value.trim().parse().ok().map(Duration::from_secs)
}

/// Whether the answer comes with a link to the next page. SSLMate gives one
/// after the last page too, for coming back to later, and says that there is
/// nothing there yet.
fn has_more(response: &Response) -> bool {
    response
        .headers()
        .get_all(LINK)
        .iter()
        .filter_map(|link| link.to_str().ok())
        .any(|link| link.contains("rel=\"next\"") && !link.contains("results=\"false\""))
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use serde_json::Value;

    use super::*;
    use crate::testing::{Server, settings};

    fn api(settings: Settings) -> Api {
        Api::new("Test", client().unwrap(), settings, 4)
    }

    async fn get(server: &Server, path: &str) -> Result<Option<Value>, String> {
        api(settings()).get(&server.url(path)).await
    }

    #[tokio::test]
    async fn an_answer_is_read_as_json() {
        let server = Server::start().await;
        server.answer("/a", 200, r#"{"x":1}"#);
        let answer = get(&server, "/a").await.unwrap().unwrap();
        assert_eq!(answer["x"], 1);
    }

    #[tokio::test]
    async fn a_page_says_whether_there_is_more() {
        let server = Server::start().await;
        let next = "link: <https://x.test/?after=1>; rel=\"next\"";
        server.answer_with("/a", 200, &format!("{next}\r\n"), "1");
        server.answer_with("/b", 200, &format!("{next}; results=\"false\"\r\n"), "1");
        server.answer("/c", 200, "1");
        for (path, more) in [("/a", true), ("/b", false), ("/c", false)] {
            let page = api(settings()).page::<Value>(&server.url(path)).await;
            assert_eq!(page.unwrap().unwrap().more, more, "{path}");
        }
    }

    #[tokio::test]
    async fn knowing_nothing_is_told_from_not_being_there() {
        let server = Server::start().await;
        server.answer("/a", 404, r#"{"detail":"No information available"}"#);
        server.answer("/b", 404, "<html>Not Found</html>");
        assert_eq!(get(&server, "/a").await, Ok(None));
        let error = get(&server, "/b").await.unwrap_err();
        assert_eq!(error, "Test answered 404 Not Found");
    }

    #[tokio::test]
    async fn passing_failures_are_tried_again_and_others_are_not() {
        let server = Server::start().await;
        server.answer("/busy", 503, "");
        server.answer("/denied", 403, "");
        server.answer("/html", 200, "<html>");
        for (path, asked, says) in [
            ("/busy", 2, "503"),
            ("/denied", 1, "403"),
            ("/html", 1, "could not be read"),
        ] {
            let error = get(&server, path).await.unwrap_err();
            assert!(error.contains(says), "{error}");
            assert_eq!(server.asked(path), asked, "{path}");
        }
    }

    #[tokio::test]
    async fn a_failure_that_passes_leaves_no_trace() {
        let server = Server::start().await;
        server.answer("/a", 502, "");
        server.answer("/a", 200, "7");
        assert_eq!(get(&server, "/a").await, Ok(Some(Value::from(7))));
    }

    #[tokio::test]
    async fn a_long_wait_is_not_waited_for() {
        let server = Server::start().await;
        server.answer_with("/a", 429, "retry-after: 3600\r\n", "");
        let started = Instant::now();
        let error = get(&server, "/a").await.unwrap_err();
        assert_eq!(error, "Test answered 429 Too Many Requests");
        assert_eq!(server.asked("/a"), 1);
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[tokio::test]
    async fn a_source_that_keeps_failing_is_left_alone() {
        let server = Server::start().await;
        server.answer("/a", 403, "");
        let api = api(settings());
        for _ in 0..10 {
            api.get::<Value>(&server.url("/a")).await.unwrap_err();
        }
        assert_eq!(server.asked("/a"), GIVE_UP_AFTER);
        let error = api.get::<Value>(&server.url("/a")).await.unwrap_err();
        assert!(error.contains("not asked again"), "{error}");
    }

    #[tokio::test]
    async fn a_source_that_is_not_there_or_silent_is_reported() {
        let settings = Settings {
            timeout: Duration::from_secs(1),
            retries: 0,
        };
        let gone = Server::start().await.into_closed().await;
        let error = api(settings).get::<Value>(&gone).await.unwrap_err();
        assert!(error.contains("could not be reached"), "{error}");

        let server = Server::start().await;
        server.answer("/a", 0, "");
        let error = api(settings)
            .get::<Value>(&server.url("/a"))
            .await
            .unwrap_err();
        assert_eq!(error, "Test did not answer within 1 s");
    }
}
