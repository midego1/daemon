use std::path::Path;
use std::time::Duration;

use daemon_http::{Client, Trust};
use daemon_jobs::Failure;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct S3Target {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub path_style: bool,
}

impl S3Target {
    pub fn host(&self) -> String {
        if self.path_style {
            self.endpoint.clone()
        } else {
            format!("{}.{}", self.bucket, self.endpoint)
        }
    }

    fn url(&self, key: &str) -> String {
        if self.path_style {
            format!("https://{}/{}/{}", self.endpoint, self.bucket, key)
        } else {
            format!("https://{}/{}", self.host(), key)
        }
    }

    fn canonical_uri(&self, key: &str) -> String {
        if self.path_style {
            format!("/{}/{}", self.bucket, uri_encode(key))
        } else {
            format!("/{}", uri_encode(key))
        }
    }
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn uri_encode(input: &str) -> String {
    let mut out = String::new();

    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }

    out
}

pub fn sign_put(
    target: &S3Target,
    key: &str,
    body_sha256: &str,
    timestamp: &str,
) -> Vec<(String, String)> {
    let uri = target.canonical_uri(key);
    sign(
        target,
        "PUT",
        &target.url(key),
        &uri,
        "",
        body_sha256,
        timestamp,
    )
}

/// SigV4 headers for a request to `url`, whose path is `uri` and whose
/// query is `query`, both already in canonical form.
fn sign(
    target: &S3Target,
    method: &str,
    url: &str,
    uri: &str,
    query: &str,
    body_sha256: &str,
    timestamp: &str,
) -> Vec<(String, String)> {
    let date = &timestamp[..8];
    // S3 checks the signature against the Host it receives. A URL that
    // doesn't parse is never sent, so the fallback signs nothing real.
    let host = daemon_http::host_header(url).unwrap_or_else(|| target.host());
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{body_sha256}\nx-amz-date:{timestamp}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request =
        format!("{method}\n{uri}\n{query}\n{canonical_headers}\n{signed_headers}\n{body_sha256}");
    let scope = format!("{date}/{}/s3/aws4_request", target.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );

    let k_date = hmac(
        format!("AWS4{}", target.secret_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac(&k_date, target.region.as_bytes());
    let k_service = hmac(&k_region, b"s3");
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));

    vec![
        ("x-amz-date".into(), timestamp.into()),
        ("x-amz-content-sha256".into(), body_sha256.into()),
        ("Authorization".into(), format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}", target.access_key)),
    ]
}

fn now_stamp() -> Result<String, String> {
    time::OffsetDateTime::now_utc()
        .format(&time::macros::format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .map_err(|e| e.to_string())
}

/// The SHA-256 of an empty body, which a list, read or delete sends.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The most pages of a listing read, 1000 keys each: far more than one
/// service's backups at a destination, and a listing past it fails.
const MAX_LIST_PAGES: usize = 50;

/// The largest object [`S3Store::get`] reads: a manifest, never a backup.
const MAX_GET: usize = 4 * 1024 * 1024;

/// Lists, reads and deletes objects in a bucket, over the same endpoint
/// and key a backup is uploaded with. Each request gives up after
/// `timeout`.
pub struct S3Store<'a> {
    target: &'a S3Target,
    egress_ok: &'a (dyn Fn(&str) -> bool + Sync),
}

impl<'a> S3Store<'a> {
    pub fn new(target: &'a S3Target, egress_ok: &'a (dyn Fn(&str) -> bool + Sync)) -> Self {
        Self { target, egress_ok }
    }

    /// A signed request, and S3's answer whatever its status.
    async fn send(
        &self,
        method: &str,
        key: &str,
        query: &str,
        timeout: Duration,
    ) -> Result<daemon_http::Response, String> {
        let host = self.target.host();
        if !(self.egress_ok)(&host) {
            return Err(format!("{host} is not a configured storage endpoint"));
        }
        let uri = self.target.canonical_uri(key);
        let url = match query {
            "" => format!("https://{host}{uri}"),
            query => format!("https://{host}{uri}?{query}"),
        };
        let headers = sign(
            self.target,
            method,
            &url,
            &uri,
            query,
            EMPTY_SHA256,
            &now_stamp()?,
        );
        let header_refs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        Client::new(Trust::WebPki, "serverosd-backup")
            .with_timeout(timeout)
            .with_max_body(MAX_GET)
            .send(method, &url, &header_refs)
            .await
            .map_err(|e| e.to_string())
    }

    /// A signed request that has to succeed.
    async fn request(
        &self,
        method: &str,
        key: &str,
        query: &str,
        timeout: Duration,
    ) -> Result<daemon_http::Response, String> {
        let response = self.send(method, key, query, timeout).await?;
        if (200..300).contains(&response.status) {
            Ok(response)
        } else {
            Err(storage_error(response.status, &response.text()))
        }
    }

    /// One page of the keys under `prefix`.
    pub async fn list_page(
        &self,
        prefix: &str,
        token: Option<&str>,
        timeout: Duration,
    ) -> Result<ListPage, String> {
        let mut pairs = vec![("list-type", "2"), ("prefix", prefix)];
        if let Some(token) = token {
            pairs.push(("continuation-token", token));
        }
        let response = self.request("GET", "", &query(&pairs), timeout).await?;
        Ok(parse_list(&response.text()))
    }

    /// An object's body, or None when S3 answers that there's no such key.
    pub async fn get(&self, key: &str, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        let response = self.send("GET", key, "", timeout).await?;
        body_or_none(response.status, response.body)
    }

    pub async fn delete(&self, key: &str, timeout: Duration) -> Result<(), String> {
        self.request("DELETE", key, "", timeout).await.map(|_| ())
    }
}

/// A canonical query string: pairs sorted by name, names and values encoded
/// as SigV4 wants (a `/` too), so the same string is signed and sent.
fn query(pairs: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| {
            (
                uri_encode(k).replace('/', "%2F"),
                uri_encode(v).replace('/', "%2F"),
            )
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Every key under `prefix`, a page at a time: `page` is asked for the
/// first page with None, then for each next one with the token the last
/// gave. Past [`MAX_LIST_PAGES`], or when a page says there's more but not
/// where, it fails rather than return part of a listing as all of it.
pub async fn list_all<F, Fut>(prefix: &str, mut page: F) -> Result<Vec<String>, String>
where
    F: FnMut(Option<String>) -> Fut,
    Fut: std::future::Future<Output = Result<ListPage, String>>,
{
    let mut keys = Vec::new();
    let mut token = None;
    for _ in 0..MAX_LIST_PAGES {
        let ListPage {
            keys: more,
            truncated,
            next,
        } = page(token.take()).await?;
        keys.extend(more);
        match (truncated, next) {
            (false, _) => return Ok(keys),
            (true, Some(next)) => token = Some(next),
            (true, None) => {
                return Err(format!(
                    "the listing of {prefix} was cut short without saying where it goes on"
                ))
            }
        }
    }
    Err(format!(
        "more than {MAX_LIST_PAGES} pages of objects under {prefix}"
    ))
}

/// A GET's answer: the body, None for a 404 (no such key), or what S3 said.
fn body_or_none(status: u16, body: Vec<u8>) -> Result<Option<Vec<u8>>, String> {
    match status {
        200..=299 => Ok(Some(body)),
        404 => Ok(None),
        status => Err(storage_error(status, &String::from_utf8_lossy(&body))),
    }
}

/// What a failed request says: the status and S3's error code and message,
/// never the rest of the body, which can echo the access key's id.
fn storage_error(status: u16, body: &str) -> String {
    let detail: Vec<String> = ["Code", "Message"]
        .iter()
        .filter_map(|name| element(body, name))
        .map(|text| text.chars().filter(|c| !c.is_control()).take(200).collect())
        .collect();
    if detail.is_empty() {
        format!("storage answered HTTP {status}")
    } else {
        format!("storage answered HTTP {status}: {}", detail.join(": "))
    }
}

/// One page of a ListObjectsV2 answer.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ListPage {
    pub keys: Vec<String>,
    /// Whether there's more after this page.
    pub truncated: bool,
    /// The token for the next page.
    pub next: Option<String>,
}

/// The keys in a ListObjectsV2 answer, and where the next page starts.
pub fn parse_list(xml: &str) -> ListPage {
    let keys = xml
        .split("<Contents>")
        .skip(1)
        .filter_map(|contents| element(contents, "Key"))
        .collect();
    let truncated = element(xml, "IsTruncated").is_some_and(|t| t == "true");
    let next = element(xml, "NextContinuationToken").filter(|t| !t.is_empty());
    ListPage {
        keys,
        truncated,
        next,
    }
}

/// The text of the first `<name>` element in `xml`, unescaped.
fn element(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(unescape(&xml[start..end]))
}

/// XML's five named entities and numeric ones; anything else is left as is.
fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let decoded = rest.find(';').and_then(|end| {
            let entity = &rest[1..end];
            let c = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => entity
                    .strip_prefix("#x")
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                    .and_then(char::from_u32),
            };
            c.map(|c| (c, end))
        });
        match decoded {
            Some((c, end)) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

pub async fn upload(
    target: &S3Target,
    key: &str,
    file: &Path,
    egress_ok: impl Fn(&str) -> bool,
) -> Result<String, Failure> {
    if !egress_ok(&target.host()) {
        return Err(Failure::new("upload", format!("{} is not a configured storage endpoint; the daemon only talks to the panel and configured storage", target.host())));
    }

    // Hashed and then sent straight from disk: holding the archive in
    // memory once pushed the daemon past its ceiling on bigger backups,
    // and it restarted mid-job.
    let (_, body_hash) = crate::sha256_file(file)
        .await
        .map_err(|e| Failure::new("upload", format!("{}: {e}", file.display())))?;
    let timestamp = time::OffsetDateTime::now_utc()
        .format(&time::macros::format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .map_err(|e| Failure::new("upload", e.to_string()))?;
    let headers = sign_put(target, key, &body_hash, &timestamp);
    let header_refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let client = Client::new(Trust::WebPki, "serverosd-backup")
        .with_timeout(std::time::Duration::from_secs(600));
    let response = client
        .put_file(&target.url(key), &header_refs, file)
        .await
        .map_err(|e| Failure::new("upload", e.to_string()))?;

    if (200..300).contains(&response.status) {
        Ok(target.url(key))
    } else {
        Err(Failure::new(
            "upload",
            format!(
                "storage answered HTTP {}: {}",
                response.status,
                response.text().chars().take(300).collect::<String>()
            ),
        )
        .with_next_step("Check the bucket name, region, and credentials in the panel."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_a_deterministic_sigv4_authorization() {
        let target = S3Target {
            endpoint: "s3.eu-west-2.amazonaws.com".into(),
            region: "eu-west-2".into(),
            bucket: "backups".into(),
            access_key: "AKIAEXAMPLE".into(),
            secret_key: "secret".into(),
            path_style: false,
        };
        let headers = sign_put(
            &target,
            "app/snap.tar.gz",
            &hex::encode(Sha256::digest(b"")),
            "20260913T120000Z",
        );

        let auth = &headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .unwrap()
            .1;
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20260913/eu-west-2/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));
        assert_eq!(auth.len(), auth.rfind('=').unwrap() + 1 + 64);
        assert_eq!(
            sign_put(
                &target,
                "app/snap.tar.gz",
                &hex::encode(Sha256::digest(b"")),
                "20260913T120000Z"
            ),
            headers
        );
    }

    #[test]
    fn signs_the_host_that_is_sent_to_a_custom_port() {
        let signature = |endpoint: &str| {
            let target = S3Target {
                endpoint: endpoint.into(),
                region: "eu-west-2".into(),
                bucket: "backups".into(),
                access_key: "AKIAEXAMPLE".into(),
                secret_key: "secret".into(),
                path_style: true,
            };
            let key = "app/snap.tar.gz";
            let headers = sign_put(
                &target,
                key,
                &hex::encode(Sha256::digest(b"")),
                "20260913T120000Z",
            );
            let auth = &headers.last().unwrap().1;
            (
                daemon_http::host_header(&target.url(key)).unwrap(),
                auth.rsplit_once("Signature=").unwrap().1.to_string(),
            )
        };

        // Both signatures were worked out outside this code, from the host
        // named beside them.
        assert_eq!(
            signature("s3.example.test:9000"),
            (
                "s3.example.test:9000".into(),
                "53ec8c832d509b49a9335fef24d1ff808df2bde20dad79b8bee0d3bace51a15d".into()
            )
        );
        // A default port written out is not sent, so it is not signed.
        assert_eq!(
            signature("s3.example.test:443"),
            (
                "s3.example.test".into(),
                "e655af1fbc3c2d03f71068d17f6f6157ef0b34ee5fb720f21f1e8944dffddd66".into()
            )
        );
    }

    #[test]
    fn path_style_and_virtual_hosted_urls() {
        let mut target = S3Target {
            endpoint: "fsn1.your-objectstorage.com".into(),
            region: "fsn1".into(),
            bucket: "b".into(),
            access_key: "".into(),
            secret_key: "".into(),
            path_style: true,
        };
        assert_eq!(
            target.url("a b"),
            "https://fsn1.your-objectstorage.com/b/a b"
        );
        assert_eq!(target.canonical_uri("a b"), "/b/a%20b");

        target.path_style = false;
        assert_eq!(target.host(), "b.fsn1.your-objectstorage.com");
    }

    #[test]
    fn a_listing_page_gives_its_keys_unescaped_and_where_the_next_starts() {
        let xml = "<?xml version=\"1.0\"?><ListBucketResult><IsTruncated>true</IsTruncated>\
            <Contents><Key>p/db/1-x/a&amp;b.sql</Key><Size>1</Size></Contents>\
            <Contents><Key>p/db/1-x/manifest.json</Key></Contents>\
            <NextContinuationToken>1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM=</NextContinuationToken>\
            </ListBucketResult>";
        assert_eq!(
            parse_list(xml),
            ListPage {
                keys: vec!["p/db/1-x/a&b.sql".into(), "p/db/1-x/manifest.json".into()],
                truncated: true,
                next: Some("1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM=".into()),
            }
        );
        assert_eq!(
            parse_list("<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"),
            ListPage::default()
        );
        // The token is sent as it was signed: sorted, `/`, `+` and `=` encoded.
        assert_eq!(
            query(&[
                ("prefix", "p/db/"),
                ("list-type", "2"),
                ("continuation-token", "a/b+c=")
            ]),
            "continuation-token=a%2Fb%2Bc%3D&list-type=2&prefix=p%2Fdb%2F"
        );
    }

    #[tokio::test]
    async fn a_listing_follows_every_page_and_never_returns_part_of_one() {
        let pages = |count: usize, last_token: bool| {
            move |token: Option<String>| {
                let n: usize = token.map_or(0, |t| t.parse().unwrap());
                let more = n + 1 < count;
                let page = ListPage {
                    keys: (0..1000).map(|k| format!("p/{n}/{k}")).collect(),
                    truncated: more,
                    next: (more && (last_token || n + 2 < count)).then(|| (n + 1).to_string()),
                };
                async move { Ok(page) }
            }
        };

        let keys = list_all("p/", pages(3, true)).await.unwrap();
        assert_eq!(keys.len(), 3000);
        assert_eq!(keys[2999], "p/2/999");

        let cut = list_all("p/", pages(3, false)).await.unwrap_err();
        assert!(cut.contains("cut short"), "{cut}");
        let endless = list_all("p/", pages(MAX_LIST_PAGES + 1, true))
            .await
            .unwrap_err();
        assert!(endless.contains("more than 50 pages"), "{endless}");
    }

    #[test]
    fn a_read_of_a_key_that_is_not_there_is_none_and_not_a_failure() {
        assert_eq!(body_or_none(200, b"{}".to_vec()), Ok(Some(b"{}".to_vec())));
        let missing = "<Error><Code>NoSuchKey</Code><Message>gone</Message></Error>";
        assert_eq!(body_or_none(404, missing.into()), Ok(None));
        assert_eq!(
            body_or_none(403, "<Error><Code>AccessDenied</Code></Error>".into()),
            Err("storage answered HTTP 403: AccessDenied".into())
        );
        assert_eq!(
            body_or_none(500, Vec::new()),
            Err("storage answered HTTP 500".into())
        );
    }

    #[test]
    fn a_refusal_says_only_s3s_code_and_message() {
        let body = "<Error><Code>AccessDenied</Code><Message>Access Denied</Message>\
            <AWSAccessKeyId>AKIAFAKEFAKEFAKE</AWSAccessKeyId></Error>";
        assert_eq!(
            storage_error(403, body),
            "storage answered HTTP 403: AccessDenied: Access Denied"
        );
        assert_eq!(storage_error(502, "<html>"), "storage answered HTTP 502");
    }

    #[test]
    fn signs_a_listing_as_aws_documents_it() {
        // AWS's own example of a signed GET with a query, with its example
        // key: "GET Bucket (List Objects)" in the SigV4 header documentation.
        let target = S3Target {
            endpoint: "s3.amazonaws.com".into(),
            region: "us-east-1".into(),
            bucket: "examplebucket".into(),
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            path_style: false,
        };
        let uri = target.canonical_uri("");
        let query = query(&[("max-keys", "2"), ("prefix", "J")]);
        let url = format!("https://{}{uri}?{query}", target.host());
        let headers = sign(
            &target,
            "GET",
            &url,
            &uri,
            &query,
            EMPTY_SHA256,
            "20130524T000000Z",
        );

        assert_eq!(
            url,
            "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J"
        );
        assert!(headers[2].1.ends_with(
            "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        ));
    }
}
