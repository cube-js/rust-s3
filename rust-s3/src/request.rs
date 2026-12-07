extern crate base64;
extern crate md5;

use maybe_async::maybe_async;
use reqwest::{Client, Response};
use time::OffsetDateTime;

use crate::bucket::Bucket;
use crate::command::Command;
use crate::command::HttpMethod;
use crate::error::S3Error;
use crate::request_trait::{Request, ResponseData};

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio_stream::StreamExt;

// S3 closes idle keep-alive connections after about 20 seconds; dropping them earlier keeps a
// request from being sent on a connection the server is closing.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

static REUSE_HTTP_CLIENT: AtomicBool = AtomicBool::new(false);

/// Makes every request of the process share pooled connections. Off by default. Enable it only
/// when all requests run on one long-lived tokio runtime: a pooled connection fails once the
/// runtime that opened it shuts down, as with the `blocking` API.
pub fn set_http_client_reuse(enabled: bool) {
    REUSE_HTTP_CLIENT.store(enabled, Ordering::Relaxed);
}

fn http_client_reuse() -> bool {
    REUSE_HTTP_CLIENT.load(Ordering::Relaxed)
}

fn client() -> Result<Client, S3Error> {
    if http_client_reuse() {
        shared_client()
    } else {
        build_client(Client::builder())
    }
}

fn shared_client() -> Result<Client, S3Error> {
    static CLIENT: Mutex<Option<Client>> = Mutex::new(None);
    let mut shared = CLIENT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(client) = shared.as_ref() {
        return Ok(client.clone());
    }
    let client = build_client(Client::builder().pool_idle_timeout(POOL_IDLE_TIMEOUT))?;
    *shared = Some(client.clone());
    Ok(client)
}

fn build_client(mut client_builder: reqwest::ClientBuilder) -> Result<Client, S3Error> {
    if cfg!(feature = "no-verify-ssl") {
        cfg_if::cfg_if! {
            if #[cfg(feature = "tokio-native-tls")]
            {
                client_builder = client_builder.danger_accept_invalid_hostnames(true);
            }

        }

        cfg_if::cfg_if! {
            if #[cfg(any(feature = "tokio-native-tls", feature = "tokio-rustls-tls"))]
            {
                client_builder = client_builder.danger_accept_invalid_certs(true);
            }

        }
    }

    Ok(client_builder.build()?)
}

// The server dropped the connection before answering: it closed it before the response or reset
// it while the request was written, which the idle timeout cannot rule out on a pooled one.
fn connection_dropped(error: &reqwest::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(e) = source {
        if let Some(e) = e.downcast_ref::<hyper::Error>() {
            if e.is_incomplete_message() {
                return true;
            }
        }
        if let Some(e) = e.downcast_ref::<std::io::Error>() {
            return matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            );
        }
        source = e.source();
    }
    false
}

// Whether S3 answers a second copy of the request the same way as the first; a dropped request
// may still have been processed, so only these are resent.
fn is_idempotent(command: &Command) -> bool {
    !matches!(
        command,
        Command::InitiateMultipartUpload { .. }
            | Command::CompleteMultipartUpload { .. }
            | Command::AbortMultipartUpload { .. }
            | Command::CreateBucket { .. }
            | Command::DeleteBucket
    )
}

// Temporary structure for making a request
pub struct Reqwest<'a> {
    pub bucket: &'a Bucket,
    pub path: &'a str,
    pub command: Command<'a>,
    pub datetime: OffsetDateTime,
    pub sync: bool,
}

#[maybe_async]
impl<'a> Request for Reqwest<'a> {
    type Response = reqwest::Response;
    type HeaderMap = reqwest::header::HeaderMap;

    fn command(&self) -> Command {
        self.command.clone()
    }

    fn path(&self) -> String {
        self.path.to_string()
    }

    fn datetime(&self) -> OffsetDateTime {
        self.datetime
    }

    fn bucket(&self) -> Bucket {
        self.bucket.clone()
    }

    async fn response(&self) -> Result<Response, S3Error> {
        // Build headers
        let headers = match self.headers() {
            Ok(headers) => headers,
            Err(e) => return Err(e),
        };

        let client = client()?;

        let method = match self.command.http_verb() {
            HttpMethod::Delete => reqwest::Method::DELETE,
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
            HttpMethod::Put => reqwest::Method::PUT,
            HttpMethod::Head => reqwest::Method::HEAD,
        };

        let url = self.url();
        let body = hyper::body::Bytes::from(self.request_body());
        // The timeout bounds the whole call, a resend included. A timeout too large for an
        // Instant means no deadline.
        let deadline = self
            .bucket
            .request_timeout
            .and_then(|t| Instant::now().checked_add(t));
        // Resent only in reuse mode, where a pooled connection may be one the server closed.
        let mut may_resend = http_client_reuse() && is_idempotent(&self.command);
        let response = loop {
            let mut request = client
                .request(method.clone(), url.as_str())
                .headers(headers.clone())
                .body(body.clone());
            if let Some(deadline) = deadline {
                request = request.timeout(deadline.saturating_duration_since(Instant::now()));
            }
            match request.send().await {
                Err(e) if may_resend && connection_dropped(&e) => {
                    log::debug!("Retrying {} {} on a closed pooled connection", method, url);
                    may_resend = false;
                }
                result => break result?,
            }
        };

        if cfg!(feature = "fail-on-err") && !response.status().is_success() {
            let status = response.status().as_u16();
            let text = response.text().await?;
            return Err(S3Error::Http(status, text));
        }

        Ok(response)
    }

    async fn response_data(&self, etag: bool) -> Result<ResponseData, S3Error> {
        let response = self.response().await?;
        let status_code = response.status().as_u16();
        let body_vec = if etag {
            if let Some(etag) = response.headers().get("ETag") {
                etag.to_str()?.as_bytes().to_vec()
            } else {
                vec![]
            }
        } else {
            response.bytes().await?.to_vec()
        };
        Ok(ResponseData::new(body_vec, status_code))
    }

    async fn response_data_to_writer<T: tokio::io::AsyncWrite + Send + Unpin>(
        &self,
        writer: &mut T,
    ) -> Result<u16, S3Error> {
        use tokio::io::AsyncWriteExt;
        let response = self.response().await?;

        let status_code = response.status();
        let mut stream = response.bytes_stream();

        while let Some(item) = stream.next().await {
            writer.write_all(&item?).await?;
        }

        Ok(status_code.as_u16())
    }

    async fn response_header(&self) -> Result<(Self::HeaderMap, u16), S3Error> {
        let response = self.response().await?;
        let status_code = response.status().as_u16();
        let headers = response.headers().clone();
        Ok((headers, status_code))
    }
}

impl<'a> Reqwest<'a> {
    pub fn new<'b>(bucket: &'b Bucket, path: &'b str, command: Command<'b>) -> Reqwest<'b> {
        Reqwest {
            bucket,
            path,
            command,
            datetime: OffsetDateTime::now_utc(),
            sync: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::bucket::Bucket;
    use crate::command::Command;
    use crate::request::Reqwest;
    use crate::request_trait::Request;
    use awscreds::Credentials;
    use http::header::{HOST, RANGE};

    // Fake keys - otherwise using Credentials::default will use actual user
    // credentials if they exist.
    fn fake_credentials() -> Credentials {
        let access_key = "AKIAIOSFODNN7EXAMPLE";
        let secert_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        Credentials::new(Some(access_key), Some(secert_key), None, None, None).unwrap()
    }

    #[test]
    fn put_object_relies_on_signed_payload_hash_not_content_md5() {
        let region = "custom-region".parse().unwrap();
        let bucket = Bucket::new("my-first-bucket", region, fake_credentials()).unwrap();
        let content_md5 = http::header::HeaderName::from_static("content-md5");
        let content_sha256 = http::header::HeaderName::from_static("x-amz-content-sha256");

        // Single PUT and streaming part (bucket.rs put_object_stream) both use PutObject.
        for multipart in [None, Some(crate::command::Multipart::new(1, "id"))] {
            let put = Reqwest::new(
                &bucket,
                "/test.file",
                Command::PutObject {
                    content: b"hello",
                    content_type: "application/octet-stream",
                    multipart,
                },
            );
            let headers = put.headers().unwrap();
            assert!(headers.get(&content_md5).is_none());
            // SHA-256 of "hello": SigV4 signs it and S3 checks the body against it.
            assert_eq!(
                headers.get(&content_sha256).map(|v| v.to_str().unwrap()),
                Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
            );
        }
    }

    #[test]
    fn sse_header_sent_only_on_object_storing_commands() {
        let region = "custom-region".parse().unwrap();
        let mut bucket = Bucket::new("my-first-bucket", region, fake_credentials()).unwrap();
        bucket.set_server_side_encryption(Some("AES256".to_string()));
        let sse = http::header::HeaderName::from_static("x-amz-server-side-encryption");

        let put = Reqwest::new(
            &bucket,
            "/test.file",
            Command::PutObject {
                content: &[],
                content_type: "application/octet-stream",
                multipart: None,
            },
        );
        assert_eq!(
            put.headers()
                .unwrap()
                .get(&sse)
                .map(|v| v.to_str().unwrap()),
            Some("AES256")
        );

        let init = Reqwest::new(
            &bucket,
            "/test.file",
            Command::InitiateMultipartUpload {
                content_type: "application/octet-stream",
            },
        );
        assert!(init.headers().unwrap().get(&sse).is_some());

        // S3 rejects the header on every other operation.
        let list = Reqwest::new(
            &bucket,
            "/",
            Command::ListObjectsV2 {
                prefix: "".to_string(),
                delimiter: None,
                continuation_token: None,
                start_after: None,
                max_keys: None,
            },
        );
        assert!(list.headers().unwrap().get(&sse).is_none());

        let get = Reqwest::new(&bucket, "/test.file", Command::GetObject);
        assert!(get.headers().unwrap().get(&sse).is_none());

        let part = Reqwest::new(
            &bucket,
            "/test.file",
            Command::UploadPart {
                part_number: 1,
                content: &[],
                upload_id: "id",
            },
        );
        assert!(part.headers().unwrap().get(&sse).is_none());

        // Streaming part uploads are issued as PutObject { multipart: Some }
        // (bucket.rs put_object_stream) — S3 rejects the SSE header on parts.
        let stream_part = Reqwest::new(
            &bucket,
            "/test.file",
            Command::PutObject {
                content: &[],
                content_type: "application/octet-stream",
                multipart: Some(crate::command::Multipart::new(1, "id")),
            },
        );
        assert!(stream_part.headers().unwrap().get(&sse).is_none());

        // And a bucket without SSE configured never sends it.
        let plain_bucket = Bucket::new(
            "my-first-bucket",
            "custom-region".parse().unwrap(),
            fake_credentials(),
        )
        .unwrap();
        let plain_put = Reqwest::new(
            &plain_bucket,
            "/test.file",
            Command::PutObject {
                content: &[],
                content_type: "application/octet-stream",
                multipart: None,
            },
        );
        assert!(plain_put.headers().unwrap().get(&sse).is_none());
    }

    #[test]
    fn url_uses_https_by_default() {
        let region = "custom-region".parse().unwrap();
        let bucket = Bucket::new("my-first-bucket", region, fake_credentials()).unwrap();
        let path = "/my-first/path";
        let request = Reqwest::new(&bucket, path, Command::GetObject);

        assert_eq!(request.url().scheme(), "https");

        let headers = request.headers().unwrap();
        let host = headers.get(HOST).unwrap();

        assert_eq!(*host, "my-first-bucket.custom-region".to_string());
    }

    #[test]
    fn url_uses_https_by_default_path_style() {
        let region = "custom-region".parse().unwrap();
        let bucket = Bucket::new("my-first-bucket", region, fake_credentials())
            .unwrap()
            .with_path_style();
        let path = "/my-first/path";
        let request = Reqwest::new(&bucket, path, Command::GetObject);

        assert_eq!(request.url().scheme(), "https");

        let headers = request.headers().unwrap();
        let host = headers.get(HOST).unwrap();

        assert_eq!(*host, "custom-region".to_string());
    }

    #[test]
    fn url_uses_scheme_from_custom_region_if_defined() {
        let region = "http://custom-region".parse().unwrap();
        let bucket = Bucket::new("my-second-bucket", region, fake_credentials()).unwrap();
        let path = "/my-second/path";
        let request = Reqwest::new(&bucket, path, Command::GetObject);

        assert_eq!(request.url().scheme(), "http");

        let headers = request.headers().unwrap();
        let host = headers.get(HOST).unwrap();
        assert_eq!(*host, "my-second-bucket.custom-region".to_string());
    }

    #[test]
    fn url_uses_scheme_from_custom_region_if_defined_with_path_style() {
        let region = "http://custom-region".parse().unwrap();
        let bucket = Bucket::new("my-second-bucket", region, fake_credentials())
            .unwrap()
            .with_path_style();
        let path = "/my-second/path";
        let request = Reqwest::new(&bucket, path, Command::GetObject);

        assert_eq!(request.url().scheme(), "http");

        let headers = request.headers().unwrap();
        let host = headers.get(HOST).unwrap();
        assert_eq!(*host, "custom-region".to_string());
    }

    #[test]
    fn test_get_object_range_header() {
        let region = "http://custom-region".parse().unwrap();
        let bucket = Bucket::new("my-second-bucket", region, fake_credentials())
            .unwrap()
            .with_path_style();
        let path = "/my-second/path";

        let request = Reqwest::new(
            &bucket,
            path,
            Command::GetObjectRange {
                start: 0,
                end: None,
            },
        );
        let headers = request.headers().unwrap();
        let range = headers.get(RANGE).unwrap();
        assert_eq!(range, "bytes=0-");

        let request = Reqwest::new(
            &bucket,
            path,
            Command::GetObjectRange {
                start: 0,
                end: Some(1),
            },
        );
        let headers = request.headers().unwrap();
        let range = headers.get(RANGE).unwrap();
        assert_eq!(range, "bytes=0-1");
    }
}
