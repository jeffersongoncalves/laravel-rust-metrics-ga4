//! Google Analytics 4 Data API for Laravel for Rust, authenticated with a service account whose
//! JSON key is stored encrypted in the database. Same shape as the other metrics crates
//! (visitors, visits, pageviews, bounce_rate, visit_duration).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::client::{self, PendingRequest};
use laravel_rust_settings::Settings;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Data API base URL.
pub const BASE_URL: &str = "https://analyticsdata.googleapis.com/v1beta";
/// OAuth scope requested for the service account.
pub const SCOPE: &str = "https://www.googleapis.com/auth/analytics.readonly";
const DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

/// Crate metric name => GA4 metric name.
pub const METRICS: [(&str, &str); 5] = [
    ("visitors", "activeUsers"),
    ("visits", "sessions"),
    ("pageviews", "screenPageViews"),
    ("bounce_rate", "bounceRate"),
    ("visit_duration", "averageSessionDuration"),
];

fn ga4_metric(name: &str) -> &str {
    METRICS
        .iter()
        .find(|(ours, _)| *ours == name)
        .map_or(name, |(_, theirs)| theirs)
}

fn our_metric(name: &str) -> &str {
    METRICS
        .iter()
        .find(|(_, theirs)| *theirs == name)
        .map_or(name, |(ours, _)| ours)
}

/// The `metrics-ga4` settings group. Empty values fall back to the `GA4_*` env vars read by
/// [`MetricsGA4ServiceProvider`] (the PHP migration seeds them from there).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GA4Settings {
    /// Numeric property id, with or without `properties/`. `GA4_PROPERTY_ID`.
    pub property_id: String,
    /// Full JSON key of a service account that is a Viewer of the property. Stored encrypted.
    /// `GA4_SERVICE_ACCOUNT_JSON`.
    pub service_account_json: String,
}

impl Settings for GA4Settings {
    const GROUP: &'static str = "metrics-ga4";
    const ENCRYPTED: &'static [&'static str] = &["service_account_json"];
}

/// A failed call.
#[derive(Debug)]
pub enum GA4Error {
    MissingCredentials,
    InvalidCredentials,
    InvalidPrivateKey,
    TokenRequestFailed(String),
    MissingPropertyId,
    /// HTTP 403.
    Forbidden,
    /// HTTP 429.
    RateLimited,
    Api {
        status: u16,
        message: String,
    },
    Http(client::Error),
}

impl fmt::Display for GA4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCredentials => {
                f.write_str("Google Analytics service account credentials are not configured.")
            }
            Self::InvalidCredentials => f.write_str(
                "The Google Analytics service account credentials are not a valid service account JSON key (client_email and private_key are required).",
            ),
            Self::InvalidPrivateKey => f.write_str(
                "The private_key of the Google Analytics service account could not be used to sign the token request.",
            ),
            Self::TokenRequestFailed(reason) => write!(
                f,
                "Google rejected the service account token request: {reason}"
            ),
            Self::MissingPropertyId => f.write_str("Google Analytics property id is not configured."),
            Self::Forbidden => f.write_str(
                "The service account has no access to this Google Analytics property. Add its client_email as a Viewer of the property.",
            ),
            Self::RateLimited => {
                f.write_str("Google Analytics Data API quota exceeded. Try again later.")
            }
            Self::Api { status, message } => write!(
                f,
                "Google Analytics Data API error ({status}): {message}"
            ),
            Self::Http(error) => write!(f, "Google Analytics request failed: {error}"),
        }
    }
}

impl std::error::Error for GA4Error {}

pub type Result<T> = std::result::Result<T, GA4Error>;

/// The fields of a service account JSON key this crate uses.
#[derive(Debug, Clone, Deserialize)]
pub struct Credentials {
    pub client_email: String,
    pub private_key: String,
    #[serde(default)]
    pub private_key_id: Option<String>,
    #[serde(default)]
    pub token_uri: Option<String>,
}

impl Credentials {
    /// Parse a service account JSON key.
    ///
    /// # Errors
    ///
    /// `MissingCredentials` when empty, `InvalidCredentials` when not a service account key.
    pub fn parse(json: &str) -> Result<Self> {
        if json.trim().is_empty() {
            return Err(GA4Error::MissingCredentials);
        }
        serde_json::from_str(json).map_err(|_| GA4Error::InvalidCredentials)
    }

    fn token_uri(&self) -> &str {
        self.token_uri.as_deref().unwrap_or(DEFAULT_TOKEN_URI)
    }

    /// The signed RS256 JWT for the bearer grant, issued at `now` (Unix seconds).
    ///
    /// # Errors
    ///
    /// `InvalidPrivateKey` when `private_key` is not a PKCS#8 RSA PEM key.
    pub fn assertion(&self, now: u64) -> Result<String> {
        let header = URL_SAFE_NO_PAD.encode(json!({"alg": "RS256", "typ": "JWT"}).to_string());
        let claims = URL_SAFE_NO_PAD.encode(
            json!({
                "iss": self.client_email,
                "scope": SCOPE,
                "aud": self.token_uri(),
                "iat": now,
                "exp": now + 3600,
            })
            .to_string(),
        );
        let message = format!("{header}.{claims}");
        let der: String = self
            .private_key
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .map(str::trim)
            .collect();
        let der = STANDARD
            .decode(der)
            .map_err(|_| GA4Error::InvalidPrivateKey)?;
        let key = RsaKeyPair::from_pkcs8(&der).map_err(|_| GA4Error::InvalidPrivateKey)?;
        let mut signature = vec![0; key.public().modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            message.as_bytes(),
            &mut signature,
        )
        .map_err(|_| GA4Error::InvalidPrivateKey)?;
        Ok(format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

// ponytail: in-process token cache (PHP uses the app cache); one token exchange per process
// and key, which is enough since tokens live an hour.
static TOKENS: LazyLock<Mutex<HashMap<String, (String, Instant)>>> = LazyLock::new(Mutex::default);

/// OAuth access token for the service account, cached until shortly before it expires.
///
/// # Errors
///
/// Invalid credentials or a rejected token request.
pub async fn access_token(credentials: &Credentials) -> Result<String> {
    let key = format!(
        "{}|{}",
        credentials.client_email,
        credentials.private_key_id.as_deref().unwrap_or_default()
    );
    if let Some((token, expires)) = TOKENS.lock().unwrap().get(&key)
        && *expires > Instant::now()
    {
        return Ok(token.clone());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let response = PendingRequest::new()
        .post(credentials.token_uri())
        .form([
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:jwt-bearer".to_owned(),
            ),
            ("assertion", credentials.assertion(now)?),
        ])
        .send()
        .await
        .map_err(GA4Error::Http)?;
    let data: Value = response.json().unwrap_or(Value::Null);
    let token = data["access_token"].as_str().unwrap_or_default();
    if response.failed() || token.is_empty() {
        let reason = match (&data["error_description"], &data["error"]) {
            (Value::String(reason), _) | (_, Value::String(reason)) => reason.clone(),
            _ => response.text().into_owned(),
        };
        return Err(GA4Error::TokenRequestFailed(reason));
    }
    let ttl = data["expires_in"]
        .as_u64()
        .unwrap_or(3600)
        .saturating_sub(120)
        .max(60);
    TOKENS.lock().unwrap().insert(
        key,
        (token.to_owned(), Instant::now() + Duration::from_secs(ttl)),
    );
    Ok(token.to_owned())
}

/// A numeric GA4 value; `bounce_rate` turns from a 0..1 ratio into a percentage.
#[must_use]
pub fn normalize(metric: &str, value: &Value) -> Option<f64> {
    let number = match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }?;
    Some(if metric == "bounce_rate" {
        (number * 10_000.0).round() / 100.0
    } else {
        number
    })
}

/// One report row; `label` is the first dimension value.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StatsRow {
    pub label: String,
    pub dimensions: BTreeMap<String, String>,
    pub metrics: BTreeMap<String, Option<f64>>,
}

fn header_names(headers: &Value) -> Vec<String> {
    headers
        .as_array()
        .into_iter()
        .flatten()
        .map(|header| header["name"].as_str().unwrap_or_default().to_owned())
        .collect()
}

impl StatsRow {
    /// Rows of a `runReport`/`runRealtimeReport` response, GA4 metric names mapped to ours.
    #[must_use]
    pub fn collection(response: &Value) -> Vec<Self> {
        let dimension_names = header_names(&response["dimensionHeaders"]);
        let metric_names: Vec<String> = header_names(&response["metricHeaders"])
            .iter()
            .map(|name| our_metric(name).to_owned())
            .collect();
        response["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                let dimensions: Vec<(String, String)> = dimension_names
                    .iter()
                    .enumerate()
                    .map(|(i, name)| {
                        let value = &row["dimensionValues"][i]["value"];
                        (name.clone(), value.as_str().unwrap_or_default().to_owned())
                    })
                    .collect();
                Self {
                    label: dimensions
                        .first()
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default(),
                    metrics: metric_names
                        .iter()
                        .enumerate()
                        .map(|(i, name)| {
                            (
                                name.clone(),
                                normalize(name, &row["metricValues"][i]["value"]),
                            )
                        })
                        .collect(),
                    dimensions: dimensions.into_iter().collect(),
                }
            })
            .collect()
    }

    #[must_use]
    pub fn metric(&self, name: &str) -> Option<f64> {
        self.metrics.get(name).copied().flatten()
    }

    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn visitors(&self) -> i64 {
        self.metric("visitors").unwrap_or(0.0) as i64
    }

    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn pageviews(&self) -> i64 {
        self.metric("pageviews").unwrap_or(0.0) as i64
    }
}

/// Property-wide totals.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AggregateStats {
    pub metrics: BTreeMap<String, Option<f64>>,
}

#[allow(clippy::cast_possible_truncation)]
impl AggregateStats {
    #[must_use]
    pub fn get(&self, metric: &str) -> Option<f64> {
        self.metrics.get(metric).copied().flatten()
    }

    #[must_use]
    pub fn visitors(&self) -> i64 {
        self.get("visitors").unwrap_or(0.0) as i64
    }

    #[must_use]
    pub fn visits(&self) -> i64 {
        self.get("visits").unwrap_or(0.0) as i64
    }

    #[must_use]
    pub fn pageviews(&self) -> i64 {
        self.get("pageviews").unwrap_or(0.0) as i64
    }

    /// Percentage (0..100).
    #[must_use]
    pub fn bounce_rate(&self) -> f64 {
        self.get("bounce_rate").unwrap_or(0.0)
    }

    /// Average session duration in seconds.
    #[must_use]
    pub fn visit_duration(&self) -> f64 {
        self.get("visit_duration").unwrap_or(0.0)
    }
}

/// GA4 Data API client.
#[derive(Debug, Clone, Default)]
pub struct GA4 {
    settings: GA4Settings,
}

#[allow(clippy::missing_errors_doc)]
impl GA4 {
    #[must_use]
    pub fn new(settings: GA4Settings) -> Self {
        Self { settings }
    }

    /// A client from the stored settings, empty values filled from the `GA4_*` env vars.
    ///
    /// # Errors
    ///
    /// When the settings can't be read or decrypted.
    pub async fn from_settings() -> laravel::Result<Self> {
        let mut settings = laravel_rust_settings::get::<GA4Settings>().await?;
        if let Some(env) = laravel::config::config().get::<GA4Settings>() {
            for (value, fallback) in [
                (&mut settings.property_id, &env.property_id),
                (
                    &mut settings.service_account_json,
                    &env.service_account_json,
                ),
            ] {
                if value.is_empty() {
                    value.clone_from(fallback);
                }
            }
        }
        Ok(Self::new(settings))
    }

    #[must_use]
    pub fn settings(&self) -> &GA4Settings {
        &self.settings
    }

    fn property(&self, property_id: Option<&str>) -> Result<String> {
        let id = property_id.unwrap_or(&self.settings.property_id).trim();
        if id.is_empty() {
            return Err(GA4Error::MissingPropertyId);
        }
        Ok(if id.starts_with("properties/") {
            id.to_owned()
        } else {
            format!("properties/{id}")
        })
    }

    /// `POST properties/{id}:{method}` (`runReport`, `runRealtimeReport`, ...).
    pub async fn call(
        &self,
        method: &str,
        body: Value,
        property_id: Option<&str>,
    ) -> Result<Value> {
        let property = self.property(property_id)?;
        let credentials = Credentials::parse(&self.settings.service_account_json)?;
        let token = access_token(&credentials).await?;
        let response = PendingRequest::new()
            .accept_json()
            .token(&token)
            .post(format!("{BASE_URL}/{property}:{method}"))
            .json(body)
            .send()
            .await
            .map_err(GA4Error::Http)?;
        let status = response.status().as_u16();
        match status {
            403 => return Err(GA4Error::Forbidden),
            429 => return Err(GA4Error::RateLimited),
            _ => {}
        }
        let data: Value = response.json().unwrap_or(Value::Null);
        if response.failed() {
            let message = data["error"]["message"]
                .as_str()
                .map_or_else(|| response.text().into_owned(), str::to_owned);
            return Err(GA4Error::Api { status, message });
        }
        Ok(if data.is_object() { data } else { json!({}) })
    }

    /// Raw `runReport`.
    pub async fn run_report(&self, body: Value, property_id: Option<&str>) -> Result<Value> {
        self.call("runReport", body, property_id).await
    }

    async fn report(
        &self,
        dimensions: &[&str],
        metrics: &[&str],
        days: u32,
        limit: Option<u32>,
        property_id: Option<&str>,
        extra: Option<(&str, Value)>,
    ) -> Result<Vec<StatsRow>> {
        let ga4_metrics: Vec<&str> = metrics.iter().map(|m| ga4_metric(m)).collect();
        let start = if days <= 1 {
            "today".to_owned()
        } else {
            format!("{}daysAgo", days - 1)
        };
        let mut body = Map::new();
        body.insert(
            "dateRanges".into(),
            json!([{"startDate": start, "endDate": "today"}]),
        );
        body.insert(
            "metrics".into(),
            ga4_metrics
                .iter()
                .map(|name| json!({"name": name}))
                .collect(),
        );
        if !dimensions.is_empty() {
            body.insert(
                "dimensions".into(),
                dimensions
                    .iter()
                    .map(|name| json!({"name": name}))
                    .collect(),
            );
        }
        if let Some(limit) = limit {
            body.insert("limit".into(), json!(limit));
            body.insert(
                "orderBys".into(),
                json!([{"metric": {"metricName": ga4_metrics.first()}, "desc": true}]),
            );
        }
        if let Some((key, value)) = extra {
            body.entry(key).or_insert(value);
        }
        let response = self.run_report(Value::Object(body), property_id).await?;
        Ok(StatsRow::collection(&response))
    }

    /// Property-wide totals over the last `days` days; empty `metrics` = all of [`METRICS`].
    pub async fn aggregate(
        &self,
        metrics: &[&str],
        days: u32,
        property_id: Option<&str>,
    ) -> Result<AggregateStats> {
        let all: Vec<&str> = METRICS.iter().map(|(ours, _)| *ours).collect();
        let metrics = if metrics.is_empty() {
            &all[..]
        } else {
            metrics
        };
        let rows = self
            .report(&[], metrics, days, None, property_id, None)
            .await?;
        Ok(AggregateStats {
            metrics: rows
                .into_iter()
                .next()
                .map(|row| row.metrics)
                .unwrap_or_default(),
        })
    }

    /// Daily buckets over the last `days` days; labels are `Y-m-d`.
    pub async fn timeseries(
        &self,
        days: u32,
        metrics: &[&str],
        property_id: Option<&str>,
    ) -> Result<Vec<StatsRow>> {
        let metrics = if metrics.is_empty() {
            &["visitors", "pageviews"][..]
        } else {
            metrics
        };
        let order = json!([{"dimension": {"dimensionName": "date"}}]);
        let mut rows = self
            .report(
                &["date"],
                metrics,
                days,
                None,
                property_id,
                Some(("orderBys", order)),
            )
            .await?;
        for row in &mut rows {
            if row.label.len() == 8 && row.label.bytes().all(|b| b.is_ascii_digit()) {
                row.label = format!(
                    "{}-{}-{}",
                    &row.label[..4],
                    &row.label[4..6],
                    &row.label[6..]
                );
            }
        }
        Ok(rows)
    }

    /// Top values of any GA4 dimension, ordered by the first metric.
    pub async fn breakdown(
        &self,
        dimension: &str,
        days: u32,
        metrics: &[&str],
        limit: u32,
        property_id: Option<&str>,
    ) -> Result<Vec<StatsRow>> {
        let metrics = if metrics.is_empty() {
            &["visitors", "pageviews"][..]
        } else {
            metrics
        };
        self.report(&[dimension], metrics, days, Some(limit), property_id, None)
            .await
    }

    pub async fn pages(
        &self,
        days: u32,
        limit: u32,
        property_id: Option<&str>,
    ) -> Result<Vec<StatsRow>> {
        self.breakdown(
            "pagePath",
            days,
            &["visitors", "pageviews"],
            limit,
            property_id,
        )
        .await
    }

    pub async fn sources(
        &self,
        days: u32,
        limit: u32,
        property_id: Option<&str>,
    ) -> Result<Vec<StatsRow>> {
        self.breakdown(
            "sessionSource",
            days,
            &["visitors", "bounce_rate"],
            limit,
            property_id,
        )
        .await
    }

    pub async fn countries(
        &self,
        days: u32,
        limit: u32,
        property_id: Option<&str>,
    ) -> Result<Vec<StatsRow>> {
        self.breakdown("country", days, &["visitors"], limit, property_id)
            .await
    }

    pub async fn browsers(
        &self,
        days: u32,
        limit: u32,
        property_id: Option<&str>,
    ) -> Result<Vec<StatsRow>> {
        self.breakdown("browser", days, &["visitors"], limit, property_id)
            .await
    }

    pub async fn devices(
        &self,
        days: u32,
        limit: u32,
        property_id: Option<&str>,
    ) -> Result<Vec<StatsRow>> {
        self.breakdown("deviceCategory", days, &["visitors"], limit, property_id)
            .await
    }

    /// Active users in the last 30 minutes.
    pub async fn realtime_visitors(&self, property_id: Option<&str>) -> Result<i64> {
        let response = self
            .call(
                "runRealtimeReport",
                json!({"metrics": [{"name": "activeUsers"}]}),
                property_id,
            )
            .await?;
        Ok(StatsRow::collection(&response)
            .first()
            .map_or(0, StatsRow::visitors))
    }
}

/// Reads the `GA4_*` env vars as the fallback for empty settings.
pub struct MetricsGA4ServiceProvider;

impl ServiceProvider for MetricsGA4ServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(GA4Settings {
            property_id: env.get("GA4_PROPERTY_ID").unwrap_or_default(),
            service_account_json: env.get("GA4_SERVICE_ACCOUNT_JSON").unwrap_or_default(),
        });
    }

    fn register(&self, _app: &mut Registrar) {}
}
