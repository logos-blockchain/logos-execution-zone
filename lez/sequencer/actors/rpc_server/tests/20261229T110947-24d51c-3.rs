mod review_http;
use review_http::*;

#[tokio::test]
async fn aggregate_response_uses_documented_overflow_code() {
    let n = LIMIT / 2 - call("").len() - 3;
    let request = format!("[{},{}]", call(&"a".repeat(n)), call(&"b".repeat(n)));
    let response = post(request).await;
    assert!(
        response.contains(r#""code":-32008"#),
        "expected -32008 for aggregate overflow, got {:.200}",
        response
    );
}
