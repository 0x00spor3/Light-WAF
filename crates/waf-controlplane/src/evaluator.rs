// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Alert evaluator (v2). A background loop that, every `eval_interval`, evaluates each configured
//! rule against the stored `decision_events`: when a rule's (per-group) count of denied events in
//! its window reaches the threshold — and the `(rule, group)` is out of cooldown — it records an
//! alert and (optionally) POSTs it to a webhook.
//!
//! Reads only the control-plane store; it never touches the WAF (zero-datapath). Delivery/query
//! failures are logged and the loop continues — a flaky webhook or a slow query never wedges alerting.

use std::time::Duration;

use serde::Serialize;
use time::OffsetDateTime;
use tracing::{info, warn};

use crate::config::{alert_url, AlertRule, WebhookFormat};
use crate::error::Result;
use crate::model::Alert;
use crate::store::Store;
use crate::stream::{EventBus, StreamKind};

/// Pure firing decision: the count reached the threshold AND the `(rule, group)` is out of cooldown.
/// Kept side-effect-free so it is unit-testable without a database.
pub fn should_fire(
    count: i64,
    threshold: i64,
    last_fired: Option<OffsetDateTime>,
    now: OffsetDateTime,
    cooldown_seconds: u64,
) -> bool {
    if count < threshold {
        return false;
    }
    match last_fired {
        None => true,
        Some(prev) => (now - prev) >= Duration::from_secs(cooldown_seconds),
    }
}

/// Human-readable summary carried on the alert (and in the webhook payload).
fn summary(rule: &AlertRule, group_key: &str, count: i64) -> String {
    match rule.group_by.column() {
        Some(col) => {
            format!("{}: {count} events ≥ {} for {col}={group_key}", rule.name, rule.threshold)
        }
        None => format!("{}: {count} events ≥ {}", rule.name, rule.threshold),
    }
}

/// Where and how fired alerts are delivered: the webhook (if any), its body format, and the
/// dashboard base URL alert links are built from (if any).
#[derive(Debug, Clone, Copy, Default)]
pub struct Delivery<'a> {
    pub webhook_url: Option<&'a str>,
    pub format: WebhookFormat,
    /// `[controlplane].public_url` — webhooks carry `{public_url}/alerts/{id}` when set.
    pub public_url: Option<&'a str>,
}

/// Run the evaluator forever (spawn as a background task). No-op if no rules are configured.
pub async fn run_evaluator(
    store: Store,
    rules: Vec<AlertRule>,
    webhook_url: Option<String>,
    webhook_format: WebhookFormat,
    public_url: Option<String>,
    interval_secs: u64,
    bus: EventBus,
) {
    if rules.is_empty() {
        info!("alerting: no [[controlplane.alerts]] rules; evaluator idle");
        return;
    }
    let client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().ok();
    if webhook_url.is_some() && client.is_none() {
        warn!("alerting: could not build the webhook HTTP client; alerts will be stored but not delivered");
    }
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs.max(1)));
    info!(rules = rules.len(), webhook = webhook_url.is_some(), interval_s = interval_secs, "alerting: evaluator started");
    let delivery = Delivery {
        webhook_url: webhook_url.as_deref(),
        format: webhook_format,
        public_url: public_url.as_deref(),
    };
    loop {
        ticker.tick().await;
        evaluate_once(&store, &rules, delivery, client.as_ref(), &bus).await;
    }
}

/// Run ONE evaluation pass over all rules (used by the loop and by tests). A per-rule error is
/// logged, not propagated, so one bad rule or a slow query never aborts the whole cycle.
pub async fn evaluate_once(
    store: &Store,
    rules: &[AlertRule],
    delivery: Delivery<'_>,
    client: Option<&reqwest::Client>,
    bus: &EventBus,
) {
    for rule in rules {
        if let Err(e) = evaluate_rule(store, rule, delivery, client, bus).await {
            warn!(rule = %rule.name, error = %e, "alert rule evaluation failed (skipping this cycle)");
        }
    }
}

/// Evaluate one rule against the current store state, firing (store + optional webhook) each group
/// that crosses the threshold and is out of cooldown.
async fn evaluate_rule(
    store: &Store,
    rule: &AlertRule,
    delivery: Delivery<'_>,
    client: Option<&reqwest::Client>,
    bus: &EventBus,
) -> Result<()> {
    let now = OffsetDateTime::now_utc();
    let since = now - Duration::from_secs(rule.window_seconds);
    for (group_key, count) in store.count_events_grouped(rule, since).await? {
        if count < rule.threshold {
            continue;
        }
        let last = store.last_alert_fired(&rule.name, &group_key).await?;
        if !should_fire(count, rule.threshold, last, now, rule.cooldown_seconds) {
            continue;
        }
        let alert = Alert {
            rule_name: rule.name.clone(),
            group_key: group_key.clone(),
            fired_at: now,
            severity: rule.severity.clone(),
            value: count,
            threshold: rule.threshold,
            summary: summary(rule, &group_key, count),
        };
        // The match snapshot keeps the alert's events resolvable after the rule changes.
        let id = store.insert_fired_alert(&alert, &rule.matcher()).await?;
        warn!(rule = %rule.name, group = %group_key, value = count, threshold = rule.threshold, "ALERT fired");
        // Push a live notice so connected dashboards refresh the Alerts view immediately.
        bus.notify(StreamKind::Alerts);
        if let (Some(url), Some(client)) = (delivery.webhook_url, client) {
            let link = alert_url(delivery.public_url, id);
            let request = webhook_request(client, url, delivery.format, id, link.as_deref(), &alert, rule);
            deliver_webhook(request, &alert).await;
        }
    }
    Ok(())
}

/// The `generic` webhook body: the alert's fields, plus its id and (with `public_url`) its link.
#[derive(Serialize)]
struct GenericBody<'a> {
    #[serde(flatten)]
    alert: &'a Alert,
    id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<&'a str>,
}

/// The one-line alert message for a Slack or Mattermost incoming webhook. `link` (the alert's
/// dashboard page) is appended bare: both auto-link a plain URL.
fn slack_text(alert: &Alert, rule: &AlertRule, link: Option<&str>) -> String {
    let group = match rule.group_by.column() {
        Some(col) => format!(", {col}={}", alert.group_key),
        None => String::new(),
    };
    let link = link.map(|l| format!(" {l}")).unwrap_or_default();
    let line = format!(
        "[{}] {}: {} events in {}s (threshold {}){group}{link}",
        alert.severity, alert.rule_name, alert.value, rule.window_seconds, alert.threshold
    );
    // Slack reads these three as control characters: an unescaped `<!channel>` would notify everyone.
    line.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The webhook POST for alert `id`, in the configured `format`.
fn webhook_request(
    client: &reqwest::Client,
    url: &str,
    format: WebhookFormat,
    id: i64,
    link: Option<&str>,
    alert: &Alert,
    rule: &AlertRule,
) -> reqwest::RequestBuilder {
    let request = client.post(url);
    match format {
        WebhookFormat::Generic => request.json(&GenericBody { alert, id, url: link }),
        WebhookFormat::Slack => request.json(&serde_json::json!({ "text": slack_text(alert, rule, link) })),
    }
}

/// Send the webhook POST. Failures are logged, never propagated (delivery is best-effort; the alert
/// is already persisted and readable via the API). `without_url`: reqwest puts the URL in its error
/// text, and a webhook URL can be a credential.
async fn deliver_webhook(request: reqwest::RequestBuilder, alert: &Alert) {
    match request.send().await {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => warn!(status = %resp.status(), rule = %alert.rule_name, "alert webhook returned non-2xx"),
        Err(e) => warn!(error = %e.without_url(), rule = %alert.rule_name, "alert webhook delivery failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secs_ago: i64) -> OffsetDateTime {
        OffsetDateTime::now_utc() - Duration::from_secs(secs_ago.max(0) as u64)
    }

    #[test]
    fn should_fire_below_threshold_is_false() {
        assert!(!should_fire(4, 5, None, OffsetDateTime::now_utc(), 300));
    }

    #[test]
    fn should_fire_at_threshold_never_fired_is_true() {
        assert!(should_fire(5, 5, None, OffsetDateTime::now_utc(), 300));
    }

    #[test]
    fn should_fire_within_cooldown_is_false() {
        // Last fired 60s ago, cooldown 300s → still cooling down.
        assert!(!should_fire(10, 5, Some(t(60)), OffsetDateTime::now_utc(), 300));
    }

    #[test]
    fn should_fire_after_cooldown_is_true() {
        // Last fired 600s ago, cooldown 300s → may fire again.
        assert!(should_fire(10, 5, Some(t(600)), OffsetDateTime::now_utc(), 300));
    }

    #[test]
    fn summary_includes_group_column_when_grouped() {
        use crate::config::GroupBy;
        let rule = AlertRule {
            name: "r".into(),
            decision: None,
            rule_id: None,
            client_ip: None,
            group_by: GroupBy::ClientIp,
            window_seconds: 60,
            threshold: 5,
            severity: "warning".into(),
            cooldown_seconds: 300,
        };
        let s = summary(&rule, "1.2.3.4", 7);
        assert!(s.contains("client_ip=1.2.3.4"), "{s}");
        assert!(s.contains('7'));
    }

    fn webhook_fixture(group_by: crate::config::GroupBy, group_key: &str) -> (Alert, AlertRule) {
        let rule = AlertRule {
            name: "block-burst".into(),
            decision: None,
            rule_id: None,
            client_ip: None,
            group_by,
            window_seconds: 60,
            threshold: 5,
            severity: "critical".into(),
            cooldown_seconds: 300,
        };
        let alert = Alert {
            rule_name: rule.name.clone(),
            group_key: group_key.into(),
            fired_at: OffsetDateTime::UNIX_EPOCH,
            severity: rule.severity.clone(),
            value: 12,
            threshold: rule.threshold,
            summary: "s".into(),
        };
        (alert, rule)
    }

    /// The body actually put on the wire for `format`, for alert id 42 with an optional `link`.
    fn rendered_body(format: WebhookFormat, alert: &Alert, rule: &AlertRule, link: Option<&str>) -> serde_json::Value {
        #[allow(deprecated)] // rustls 0.23.48: ring has no post-quantum kx; tracked in #137
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::new();
        let request =
            webhook_request(&client, "https://hook.test/", format, 42, link, alert, rule).build().unwrap();
        serde_json::from_slice(request.body().unwrap().as_bytes().unwrap()).unwrap()
    }

    #[test]
    fn generic_webhook_body_is_the_alert_json_plus_its_id() {
        use crate::config::GroupBy;
        let (alert, rule) = webhook_fixture(GroupBy::ClientIp, "1.2.3.4");
        let mut want = serde_json::to_value(&alert).unwrap();
        want["id"] = 42.into();
        assert_eq!(rendered_body(WebhookFormat::Generic, &alert, &rule, None), want, "no `url` without public_url");

        want["url"] = "https://cp.test/alerts/42".into();
        assert_eq!(rendered_body(WebhookFormat::Generic, &alert, &rule, Some("https://cp.test/alerts/42")), want);
    }

    #[test]
    fn slack_webhook_body_is_one_text_line() {
        use crate::config::GroupBy;
        let (alert, rule) = webhook_fixture(GroupBy::ClientIp, "1.2.3.4");
        assert_eq!(
            rendered_body(WebhookFormat::Slack, &alert, &rule, None),
            serde_json::json!({
                "text": "[critical] block-burst: 12 events in 60s (threshold 5), client_ip=1.2.3.4"
            })
        );

        let (alert, rule) = webhook_fixture(GroupBy::None, "");
        assert_eq!(
            rendered_body(WebhookFormat::Slack, &alert, &rule, None),
            serde_json::json!({ "text": "[critical] block-burst: 12 events in 60s (threshold 5)" })
        );
    }

    #[test]
    fn slack_text_ends_with_the_alert_link() {
        use crate::config::GroupBy;
        let (alert, rule) = webhook_fixture(GroupBy::ClientIp, "1.2.3.4");
        assert_eq!(
            rendered_body(WebhookFormat::Slack, &alert, &rule, Some("https://cp.test/alerts/42")),
            serde_json::json!({
                "text": "[critical] block-burst: 12 events in 60s (threshold 5), client_ip=1.2.3.4 \
                         https://cp.test/alerts/42"
            })
        );
    }

    #[test]
    fn slack_text_escapes_control_characters() {
        use crate::config::GroupBy;
        let (alert, rule) = webhook_fixture(GroupBy::RuleId, "<!channel> & <http://x|y>");
        assert_eq!(
            slack_text(&alert, &rule, None),
            "[critical] block-burst: 12 events in 60s (threshold 5), \
             rule_id=&lt;!channel&gt; &amp; &lt;http://x|y&gt;"
        );
    }

    #[tokio::test]
    async fn evaluator_fires_then_cooldown_env_gated() {
        use crate::config::GroupBy;
        use crate::model::DecisionEvent;
        let Ok(url) = std::env::var("WAF_CP_DATABASE_URL") else {
            eprintln!("skipping: WAF_CP_DATABASE_URL not set");
            return;
        };
        let store = Store::connect(&url).await.expect("connect");
        store.migrate().await.expect("migrate");

        // Unique rule_id + rule name isolate this run from any other rows in a shared test DB.
        let nanos = OffsetDateTime::now_utc().unix_timestamp_nanos();
        let uniq_rule_id = format!("evrule-{nanos}");
        let uniq_name = format!("evtest-{nanos}");
        for i in 0..3 {
            let ev = DecisionEvent {
                request_id: format!("ev-{nanos}-{i}"),
                ts: OffsetDateTime::now_utc(),
                node: "n".into(),
                method: Some("GET".into()),
                path: Some("/".into()),
                client_ip: Some("7.7.7.7".into()),
                decision: "blocked".into(),
                rule_id: Some(uniq_rule_id.clone()),
                reason: None,
                score: 5,
                contributions: vec![],
            };
            store.insert_decision_event(&ev).await.expect("insert event");
        }

        let rule = AlertRule {
            name: uniq_name.clone(),
            decision: Some("blocked".into()),
            rule_id: Some(uniq_rule_id.clone()),
            client_ip: None,
            group_by: GroupBy::ClientIp,
            window_seconds: 3600,
            threshold: 3,
            severity: "critical".into(),
            cooldown_seconds: 3600,
        };

        // First cycle: 3 blocks from 7.7.7.7 reach threshold 3 → one alert fires (no webhook).
        let bus = EventBus::new();
        evaluate_rule(&store, &rule, Delivery::default(), None, &bus).await.expect("cycle 1");
        let fired = |alerts: Vec<crate::model::FiredAlert>| {
            alerts.iter().filter(|a| a.alert.rule_name == uniq_name).count()
        };
        assert_eq!(fired(store.recent_alerts(500).await.unwrap()), 1, "one alert on first cycle");

        // The fired alert carries the rule's match snapshot, and it resolves back to the 3 events.
        let id = store.recent_alerts(500).await.unwrap().into_iter().find(|a| a.alert.rule_name == uniq_name).unwrap().id;
        let (fired_alert, snapshot) = store.get_alert(id).await.unwrap().expect("alert by id");
        assert_eq!(snapshot.as_ref(), Some(&rule.matcher()), "evaluator stores the match snapshot");
        let events = store.alert_events(&fired_alert.alert, &rule.matcher(), 100, 0).await.unwrap();
        assert_eq!(events.len(), 3, "{events:?}");
        assert!(events.iter().all(|e| e.event.request_id.starts_with(&format!("ev-{nanos}-"))));

        // Second cycle immediately: still over threshold, but cooldown (3600s) blocks a re-fire.
        evaluate_rule(&store, &rule, Delivery::default(), None, &bus).await.expect("cycle 2");
        assert_eq!(fired(store.recent_alerts(500).await.unwrap()), 1, "cooldown prevents a second fire");
    }
}
