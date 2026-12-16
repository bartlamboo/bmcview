//! The embedded ISO server, fetched with a real HTTP client.

use std::io::Write;

use bmcview_driver_api::Publisher;
use bmcview_kit::isoserver::IsoServer;

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + i / 251) as u8).collect()
}

async fn fetch(
    url: &str,
    range: Option<&str>,
    head: bool,
) -> (u16, Vec<u8>, reqwest::header::HeaderMap) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut r = if head {
        client.head(url)
    } else {
        client.get(url)
    };
    if let Some(range) = range {
        r = r.header("Range", range);
    }
    let resp = r.send().await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    (status, resp.bytes().await.unwrap().to_vec(), headers)
}

#[tokio::test]
async fn full_range_head_log_and_unpublish() {
    let data = pattern(700_000);
    let mut file = tempfile::Builder::new()
        .suffix(" my image.bin")
        .tempfile()
        .unwrap();
    file.write_all(&data).unwrap();
    let server = IsoServer::start("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let published = server.publish(file.path(), "127.0.0.1").unwrap();
    assert!(published.url.ends_with(".iso"), "{}", published.url);
    assert!(!published.url.contains(' '));

    let (status, body, headers) = fetch(&published.url, None, false).await;
    assert_eq!(status, 200);
    assert_eq!(body, data);
    assert_eq!(headers["accept-ranges"], "bytes");

    let (status, body, headers) = fetch(&published.url, Some("bytes=1000-300999"), false).await;
    assert_eq!(status, 206);
    assert_eq!(body, &data[1000..301_000]);
    assert_eq!(headers["content-range"], "bytes 1000-300999/700000");

    let (status, body, _) = fetch(&published.url, Some("bytes=-10"), false).await;
    assert_eq!((status, body.as_slice()), (206, &data[699_990..]));

    let (status, body, headers) = fetch(&published.url, None, true).await;
    assert_eq!((status, body.len()), (200, 0));
    assert_eq!(headers["content-length"], "700000");

    let (status, _, headers) = fetch(&published.url, Some("bytes=700000-"), false).await;
    assert_eq!(status, 416);
    assert_eq!(headers["content-range"], "bytes */700000");

    // A guessed token gets nothing.
    let bad = published.url.replace("/iso/", "/iso/0");
    assert_eq!(fetch(&bad, None, false).await.0, 404);

    let log = server.access_log();
    assert_eq!(log.len(), 6);
    assert_eq!(log[1].range.as_deref(), Some("bytes=1000-300999"));
    assert_eq!((log[1].status, log[1].bytes), (206, 300_000));
    assert!(log[1].peer.is_loopback());
    assert_eq!(log[3].method, "HEAD");
    assert_eq!(log[5].status, 404);

    let url = published.url.clone();
    drop(published);
    assert_eq!(fetch(&url, None, false).await.0, 404, "unpublished on drop");
}

#[tokio::test]
async fn only_the_bmc_may_fetch() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&pattern(4096)).unwrap();
    let server = IsoServer::start("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    // Published for another address than the one we fetch from (loopback).
    let published = server.publish(file.path(), "192.0.2.7").unwrap();
    assert_eq!(fetch(&published.url, None, false).await.0, 403);
    assert_eq!(server.access_log()[0].status, 403);
}
