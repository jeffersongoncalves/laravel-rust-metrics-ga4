![Laravel Rust Metrics GA4](banners/laravel-rust-metrics-ga4.png)

# Laravel Rust Metrics GA4

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-metrics-ga4?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-metrics-ga4/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-metrics-ga4/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-metrics-ga4/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-metrics-ga4?style=flat-square)](LICENSE.md)

[Google Analytics 4](https://developers.google.com/analytics/devguides/reporting/data/v1) Data API client for [Laravel for Rust](https://laravel.com/rust): visitors, sessions, pageviews, bounce rate, session duration, daily timeseries, top pages, sources, countries, browsers, devices and realtime users. Authenticated with a service account (RS256 JWT bearer grant, signed with [ring](https://github.com/briansmith/ring)).

The credentials are stored in the database with [laravel-rust-settings](https://github.com/jeffersongoncalves/laravel-rust-settings), in the same rows as the PHP package (group `metrics-ga4`, service account JSON encrypted with your `APP_KEY`).

Rust port of [jeffersongoncalves/laravel-metrics-ga4](https://github.com/jeffersongoncalves/laravel-metrics-ga4).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

> Looking for the tracking tag instead? Use [laravel-rust-gtag](https://github.com/jeffersongoncalves/laravel-rust-gtag).

## Installation

```toml
[dependencies]
jeffersongoncalves-laravel-rust-metrics-ga4 = "0.1"
jeffersongoncalves-laravel-rust-settings = "0.1"
```

```rust
use laravel_rust_metrics_ga4::MetricsGA4ServiceProvider;
use laravel_rust_settings::SettingsServiceProvider;

providers.add(SettingsServiceProvider);
providers.add(MetricsGA4ServiceProvider);
```

## Configuration

| Setting | Env fallback |
|---|---|
| `property_id` | `GA4_PROPERTY_ID` |
| `service_account_json` (encrypted) | `GA4_SERVICE_ACCOUNT_JSON` |

1. Create a service account in Google Cloud, enable the Google Analytics Data API and download its JSON key.
2. In GA4, Admin > Property access management, add the service account's `client_email` as a Viewer.
3. Save the property id (Admin > Property details) and the full JSON key.

An empty setting uses its env var, like the PHP settings migration that seeds them from `.env`. Change them with `laravel_rust_settings::save(&GA4Settings { .. })`.

## Usage

```rust
use laravel_rust_metrics_ga4::GA4;

let ga4 = GA4::from_settings().await?;

let stats = ga4.aggregate(&[], 30, None).await?;
stats.visitors(); stats.visits(); stats.pageviews(); stats.bounce_rate(); stats.visit_duration();

let days = ga4.timeseries(30, &[], None).await?; // labels are Y-m-d
let pages = ga4.pages(7, 10, None).await?;       // Vec<StatsRow>
pages[0].label; pages[0].visitors();

ga4.breakdown("city", 30, &["visitors"], 20, None).await?;
ga4.realtime_visitors(None).await?;
ga4.run_report(serde_json::json!({ /* any runReport body */ }), None).await?;
```

Metric names `visitors`, `visits`, `pageviews`, `bounce_rate` and `visit_duration` map to `activeUsers`, `sessions`, `screenPageViews`, `bounceRate` (as a percentage) and `averageSessionDuration`; any other GA4 metric name passes through. Breakdowns: `pages`, `sources`, `countries`, `browsers`, `devices`. The last argument picks another property.

The access token is cached in memory until two minutes before it expires.

## Errors

Calls return `Result<T, GA4Error>`: `MissingCredentials`, `InvalidCredentials`, `InvalidPrivateKey`, `TokenRequestFailed`, `MissingPropertyId`, `Forbidden` (403), `RateLimited` (429), `Api { status, message }` and `Http`.

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
