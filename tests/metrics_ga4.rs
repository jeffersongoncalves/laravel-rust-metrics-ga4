use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::config::Env;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_rust_metrics_ga4::{Credentials, GA4, GA4Error, GA4Settings, SCOPE};
use ring::signature::{KeyPair, RSA_PKCS1_2048_8192_SHA256, RsaKeyPair, UnparsedPublicKey};
use serde_json::{Value, json};

/// Throwaway 2048-bit PKCS#8 key generated for these tests (base64 DER, no PEM markers).
const KEY: &str = include_str!("fixtures/test-key.b64");

fn pem() -> String {
    format!("-----BEGIN PRIVATE KEY-----\n{KEY}\n-----END PRIVATE KEY-----\n")
}

fn credentials(email: &str) -> String {
    json!({
        "type": "service_account",
        "client_email": email,
        "private_key": pem(),
        "private_key_id": "kid",
        "token_uri": "https://oauth2.example.test/token",
    })
    .to_string()
}

fn ga4(email: &str) -> GA4 {
    GA4::new(GA4Settings {
        property_id: "123".into(),
        service_account_json: credentials(email),
    })
}

fn app() -> Application {
    Application::configure()
        .replace_env(Env::default())
        .create()
}

#[test]
fn signs_a_verifiable_rs256_assertion() {
    let credentials = Credentials::parse(&credentials("sa@p.iam.gserviceaccount.com")).unwrap();
    let jwt = credentials.assertion(1_700_000_000).unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);

    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    assert_eq!(header, json!({"alg": "RS256", "typ": "JWT"}));
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(claims["iss"], "sa@p.iam.gserviceaccount.com");
    assert_eq!(claims["scope"], SCOPE);
    assert_eq!(claims["aud"], "https://oauth2.example.test/token");
    assert_eq!(claims["exp"], 1_700_003_600);

    let pair = RsaKeyPair::from_pkcs8(&STANDARD.decode(KEY.trim()).unwrap()).unwrap();
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pair.public_key().as_ref())
        .verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &URL_SAFE_NO_PAD.decode(parts[2]).unwrap(),
        )
        .unwrap();

    assert!(matches!(
        Credentials::parse(" "),
        Err(GA4Error::MissingCredentials)
    ));
    assert!(matches!(
        Credentials::parse("{}"),
        Err(GA4Error::InvalidCredentials)
    ));
    let broken = Credentials::parse(r#"{"client_email":"a","private_key":"nope"}"#).unwrap();
    assert!(matches!(
        broken.assertion(0),
        Err(GA4Error::InvalidPrivateKey)
    ));
}

#[tokio::test]
async fn exchanges_the_token_and_maps_the_report() {
    app()
        .scope(async || {
            let http = client::fake()
                .with(
                    "oauth2.example.test/*",
                    json!({"access_token": "ya29.token", "expires_in": 3600}),
                )
                .with(
                    "*",
                    json!({
                        "dimensionHeaders": [{"name": "date"}],
                        "metricHeaders": [{"name": "activeUsers"}, {"name": "bounceRate"}],
                        "rows": [{"dimensionValues": [{"value": "20260105"}], "metricValues": [{"value": "12"}, {"value": "0.4567"}]}]
                    }),
                );
            let client = ga4("report@p.iam.gserviceaccount.com");
            let rows = client.timeseries(7, &["visitors", "bounce_rate"], None).await.unwrap();
            assert_eq!(rows[0].label, "2026-01-05");
            assert_eq!(rows[0].visitors(), 12);
            assert_eq!(rows[0].metric("bounce_rate"), Some(45.67));
            client.pages(30, 5, None).await.unwrap();

            let sent = http.sent();
            assert_eq!(sent.len(), 3, "the token is cached after the first exchange");
            assert!(String::from_utf8_lossy(sent[0].body()).contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"));
            assert_eq!(sent[1].url(), "https://analyticsdata.googleapis.com/v1beta/properties/123:runReport");
            assert_eq!(sent[1].header("authorization"), Some("Bearer ya29.token"));
            let body = sent[1].json::<Value>().unwrap();
            assert_eq!(body["dateRanges"][0]["startDate"], "6daysAgo");
            assert_eq!(body["metrics"], json!([{"name": "activeUsers"}, {"name": "bounceRate"}]));
            assert_eq!(body["orderBys"][0]["dimension"]["dimensionName"], "date");
            let pages = sent[2].json::<Value>().unwrap();
            assert_eq!(pages["limit"], 5);
            assert_eq!(pages["orderBys"][0]["metric"]["metricName"], "activeUsers");
        })
        .await;
}

#[tokio::test]
async fn reports_errors() {
    app()
        .scope(async || {
            let _http = client::fake().with(
                "oauth2.example.test/*",
                client::response()
                    .status(400)
                    .json(json!({"error": "invalid_grant", "error_description": "Invalid JWT"})),
            );
            let error = ga4("denied@p.iam.gserviceaccount.com")
                .realtime_visitors(None)
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "Google rejected the service account token request: Invalid JWT"
            );

            let _http = client::fake()
                .with("oauth2.example.test/*", json!({"access_token": "t"}))
                .with("*", client::response().status(403).json(json!({})));
            assert!(matches!(
                ga4("forbidden@p.iam.gserviceaccount.com")
                    .realtime_visitors(None)
                    .await,
                Err(GA4Error::Forbidden)
            ));

            assert!(matches!(
                GA4::default().realtime_visitors(None).await,
                Err(GA4Error::MissingPropertyId)
            ));
        })
        .await;
}
