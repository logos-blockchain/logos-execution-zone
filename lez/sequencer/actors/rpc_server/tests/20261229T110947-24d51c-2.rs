mod review_http;
use review_http::*;

#[tokio::test]
async fn oversized_result_error_respects_body_limit() {
    let request = call(&"x".repeat(LIMIT - call("").len() - 1));
    let response = post(request).await;
    assert!(response.contains(r#""code":-32008"#));
    assert!(
        response.len() <= LIMIT,
        "oversize error body is {} bytes, maximum {LIMIT}",
        response.len()
    );
}
