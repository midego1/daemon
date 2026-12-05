use std::path::Path;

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
    sign(target, "PUT", key, "", body_sha256, timestamp)
}

/// SigV4 headers for a request to `key` (empty for the bucket itself) with
/// `query` already in canonical form: sorted, and encoded as [`query`] does.
pub fn sign(
    target: &S3Target,
    method: &str,
    key: &str,
    query: &str,
    body_sha256: &str,
    timestamp: &str,
) -> Vec<(String, String)> {
    let date = &timestamp[..8];
    let host = target.host();
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{body_sha256}\nx-amz-date:{timestamp}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{}\n{query}\n{canonical_headers}\n{signed_headers}\n{body_sha256}",
        target.canonical_uri(key)
    );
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

/// A canonical query string: pairs sorted by name, names and values encoded
/// as SigV4 wants (a `/` too), so the same string is signed and sent.
pub fn query(pairs: &[(&str, &str)]) -> String {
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

fn now_stamp() -> Result<String, Failure> {
    time::OffsetDateTime::now_utc()
        .format(&time::macros::format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .map_err(|e| Failure::new("storage", e.to_string()))
}

/// The SHA-256 of an empty body, which every request but an upload sends.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The most pages of a listing read: 1000 keys each, far more than the
/// backups of one service a machine can be asked to keep.
const MAX_LIST_PAGES: usize = 50;

/// A bucket the daemon lists, reads and removes backups in, over the same
/// endpoint it uploads them to.
pub struct S3Store<'a> {
    target: &'a S3Target,
    client: Client,
}

impl<'a> S3Store<'a> {
    pub fn new(target: &'a S3Target) -> Self {
        Self {
            target,
            client: Client::new(Trust::WebPki, "serverosd-backup")
                .with_timeout(std::time::Duration::from_secs(60))
                .with_max_body(8 * 1024 * 1024),
        }
    }

    async fn send(
        &self,
        method: &str,
        key: &str,
        query: &str,
    ) -> Result<daemon_http::Response, Failure> {
        let headers = sign(self.target, method, key, query, EMPTY_SHA256, &now_stamp()?);
        let header_refs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let mut url = format!(
            "https://{}{}",
            self.target.host(),
            self.target.canonical_uri(key)
        );
        if !query.is_empty() {
            url.push('?');
            url.push_str(query);
        }
        let response = match method {
            "DELETE" => self.client.delete(&url, &header_refs).await,
            _ => self.client.get_with_headers(&url, &header_refs).await,
        }
        .map_err(|e| Failure::new("storage", e.to_string()))?;

        if (200..300).contains(&response.status) {
            Ok(response)
        } else {
            Err(
                Failure::new("storage", storage_error(response.status, &response.text()))
                    .with_next_step(
                        "Check that the destination's key may list and delete in the bucket.",
                    ),
            )
        }
    }

    /// Every key under `prefix`, following the listing page by page.
    pub async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, Failure> {
        list_pages(prefix, |token| async move {
            let mut pairs = vec![("list-type", "2"), ("prefix", prefix)];
            if let Some(token) = &token {
                pairs.push(("continuation-token", token));
            }
            let response = self.send("GET", "", &query(&pairs)).await?;
            Ok(parse_list(&response.text()))
        })
        .await
    }

    pub async fn get_object(&self, key: &str) -> Result<Vec<u8>, Failure> {
        Ok(self.send("GET", key, "").await?.body)
    }

    pub async fn delete_object(&self, key: &str) -> Result<(), Failure> {
        self.send("DELETE", key, "").await.map(|_| ())
    }
}

/// Every key under `prefix`, a page at a time: `page` is asked for the
/// first page with None, then for each next one with the token the last
/// gave. Past [`MAX_LIST_PAGES`], or when a page says there's more but not
/// where, it fails rather than count what it hasn't seen.
pub async fn list_pages<F, Fut>(prefix: &str, mut page: F) -> Result<Vec<String>, Failure>
where
    F: FnMut(Option<String>) -> Fut,
    Fut: std::future::Future<Output = Result<ListPage, Failure>>,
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
                return Err(Failure::new(
                    "storage",
                    format!(
                        "the listing of {prefix} was cut short without saying where it goes on"
                    ),
                ))
            }
        }
    }
    Err(Failure::new(
        "storage",
        format!("more than {MAX_LIST_PAGES} pages of objects under {prefix}"),
    ))
}

/// What a failed request says, for the job and the actions log: the
/// status and S3's error code and message, never the rest of the body,
/// which can echo the access key's id.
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

fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';') else {
            break;
        };
        let entity = &rest[1..end];
        let decoded = match entity {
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
        match decoded {
            Some(c) => {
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
    let timestamp = now_stamp().map_err(|e| Failure::new("upload", e.message))?;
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
        Err(
            Failure::new("upload", storage_error(response.status, &response.text()))
                .with_next_step("Check the bucket name, region, and credentials in the panel."),
        )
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

    /// AWS's own example for SigV4 with S3: "GET Bucket (List Objects)".
    #[test]
    fn signs_a_listing_as_aws_documents_it() {
        let target = S3Target {
            endpoint: "s3.amazonaws.com".into(),
            region: "us-east-1".into(),
            bucket: "examplebucket".into(),
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            path_style: false,
        };
        let headers = sign(
            &target,
            "GET",
            "",
            &query(&[("prefix", "J"), ("max-keys", "2")]),
            EMPTY_SHA256,
            "20130524T000000Z",
        );

        assert!(headers.iter().any(|(k, v)| k == "Authorization"
            && v.ends_with(
                "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
            )));
        assert_eq!(EMPTY_SHA256, hex::encode(Sha256::digest(b"")));
    }

    #[test]
    fn a_query_is_sorted_and_encodes_slashes() {
        assert_eq!(
            query(&[("prefix", "acme/web 1/"), ("list-type", "2")]),
            "list-type=2&prefix=acme%2Fweb%201%2F"
        );
    }

    #[test]
    fn reads_the_keys_and_next_page_of_a_listing() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>backups</Name><Prefix>acme/pg/</Prefix><KeyCount>2</KeyCount>
  <MaxKeys>1000</MaxKeys><IsTruncated>true</IsTruncated>
  <NextContinuationToken>1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM=</NextContinuationToken>
  <Contents><Key>acme/pg/100-scheduled/manifest.json</Key><Size>412</Size></Contents>
  <Contents><Key>acme/pg/100-scheduled/a&amp;b&#x2F;c.sql</Key><Size>9</Size></Contents>
</ListBucketResult>"#;

        let page = parse_list(xml);
        assert_eq!(
            page.keys,
            vec![
                "acme/pg/100-scheduled/manifest.json",
                "acme/pg/100-scheduled/a&b/c.sql"
            ]
        );
        assert_eq!(
            page.next.as_deref(),
            Some("1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM=")
        );

        assert!(page.truncated);
        let last = parse_list(
            "<ListBucketResult><IsTruncated>false</IsTruncated><KeyCount>0</KeyCount></ListBucketResult>",
        );
        assert_eq!(last, ListPage::default());
        assert_eq!(unescape("a & b &bogus; &lt;"), "a & b &bogus; <");
    }

    #[tokio::test]
    async fn follows_every_page_of_a_long_listing() {
        // 2500 keys, as S3 gives them: 1000 a page.
        let all: Vec<String> = (0..2500).map(|n| format!("p/s/{n}-x/f")).collect();
        let asked = std::sync::Mutex::new(Vec::new());
        let keys = list_pages("p/s/", |token: Option<String>| {
            asked.lock().unwrap().push(token.clone());
            let start: usize = token.map(|t| t.parse().unwrap()).unwrap_or(0);
            let end = (start + 1000).min(all.len());
            let page = ListPage {
                keys: all[start..end].to_vec(),
                truncated: end < all.len(),
                next: (end < all.len()).then(|| end.to_string()),
            };
            async move { Ok(page) }
        })
        .await
        .unwrap();

        assert_eq!(keys, all);
        assert_eq!(
            *asked.lock().unwrap(),
            vec![None, Some("1000".into()), Some("2000".into())]
        );
    }

    #[tokio::test]
    async fn a_listing_that_never_ends_or_loses_its_place_fails() {
        let endless = list_pages("p/", |_| async {
            Ok(ListPage {
                keys: vec!["p/k".into()],
                truncated: true,
                next: Some("again".into()),
            })
        })
        .await
        .unwrap_err();
        assert!(endless.message.contains("more than 50 pages"));

        let lost = list_pages("p/", |_| async {
            Ok(ListPage {
                keys: vec!["p/k".into()],
                truncated: true,
                next: None,
            })
        })
        .await
        .unwrap_err();
        assert!(lost.message.contains("cut short"));
    }

    #[test]
    fn a_storage_error_keeps_its_code_and_message_but_not_the_key_id() {
        let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match</Message><AWSAccessKeyId>AKIAIOSFODNN7EXAMPLE</AWSAccessKeyId><StringToSign>AWS4-HMAC-SHA256</StringToSign></Error>";
        assert_eq!(
            storage_error(403, body),
            "storage answered HTTP 403: SignatureDoesNotMatch: The request signature we calculated does not match"
        );
        assert_eq!(
            storage_error(502, "<html>bad gateway AKIA</html>"),
            "storage answered HTTP 502"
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
}
