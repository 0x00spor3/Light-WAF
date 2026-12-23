// SPDX-FileCopyrightText: 2026 0x00spor3
// SPDX-License-Identifier: Apache-2.0

//! Light WAF — **per-node rule-management agent** (§7 write-path v3, enterprise).
//!
//! The agent is the pull-side of the write path. It polls the control plane for the current managed
//! ruleset version; when a new version appears it **pre-validates** the content with the OPEN seclang
//! parser, writes it **atomically** to the managed `.conf` the WAF loads (`[modules.crs].files`), and
//! runs a configurable `reload_command` (a SIGHUP) so the WAF reloads it. On every poll it reports the
//! outcome back, so the control plane's convergence view is truthful and a dead agent goes silent.
//!
//! **The agent is the only check on a ruleset.** The WAF's reload validates its configuration, not the
//! rules: it loads those it understands and leaves out the rest, so a file with a typo would quietly
//! protect less. [`validate_ruleset`] therefore refuses any text that would not do what it says, and
//! the WAF keeps the rules it has. **Zero-core**: the agent writes a file the core already reads and
//! triggers the core's existing SIGHUP reload — nothing on the datapath changes.

use std::io;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use waf_detection::crs::ast::IssueKind;
use waf_detection::crs::CrsModule;

pub mod config;

pub use config::AgentConfig;

/// The comment line that lets a version with no rules replace the ones on the node. Without it such a
/// version is refused: it is far more often a mistake than a wish to remove every managed rule.
pub const ALLOW_EMPTY: &str = "# allow-empty-ruleset";

/// How long one request to the control plane may take. A connection that never answers must not stop
/// the polling, and the reports with it.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The current-version payload from `GET /api/rules/current`. `version`/`content` are both `None`
/// when nothing has been published yet (the agent then leaves the WAF untouched).
#[derive(Debug, Clone, Deserialize)]
pub struct CurrentRule {
    pub version: Option<i64>,
    pub content: Option<String>,
}

/// The result of one poll cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// Nothing to do: no version published, or the current version is already applied.
    Unchanged,
    /// A new version was validated, written and reloaded successfully.
    Applied(i64),
    /// A new version failed pre-validation; the WAF was NOT touched.
    Rejected { version: i64, reason: String },
    /// The control plane did not answer, or a write or reload failed after validation. The next poll
    /// tries again.
    Error(String),
}

/// What the agent remembers between polls. It starts empty: the first poll applies the current version.
#[derive(Debug, Default)]
pub struct AgentState {
    /// The last version the WAF was reloaded with.
    applied: Option<i64>,
    /// The warnings `applied` was accepted with, repeated in every report.
    warnings: String,
    /// The managed file holds a version whose reload failed, so `applied` is not what it contains.
    reload_failed: bool,
}

/// A ruleset the WAF can be given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    pub rules: usize,
    /// Lines that do nothing here but take nothing away either, as `line N: …`.
    pub warnings: Vec<String>,
}

/// Pre-validate a candidate ruleset with the OPEN seclang parser. `Err` says, line by line, what the
/// WAF would drop or do differently from what the text says: a rule outside the supported subset (bad
/// regex, missing id, unsupported operator, …), an unknown directive, a repeated id, an `allow`, …
/// A text with no rules is refused too, unless it has the [`ALLOW_EMPTY`] line.
pub fn validate_ruleset(content: &str) -> Result<Accepted, String> {
    let module = CrsModule::from_source(content);
    let mut problems: Vec<(usize, String)> =
        module.skipped().iter().map(|s| (s.line_no, s.reason.clone())).collect();
    let mut warnings = Vec::new();
    for issue in module.issues() {
        match issue.kind {
            IssueKind::NoEffect(_) | IssueKind::RemovesNothing(_) => {
                warnings.push(format!("line {}: {}", issue.line_no, issue.kind));
            }
            _ => problems.push((issue.line_no, issue.kind.to_string())),
        }
    }
    if !problems.is_empty() {
        problems.sort_by_key(|(line_no, _)| *line_no);
        return Err(summary(problems.iter().map(|(line_no, text)| format!("line {line_no}: {text}"))));
    }
    if module.loaded_count() == 0 && !content.lines().any(|l| l.trim() == ALLOW_EMPTY) {
        return Err(format!(
            "no rules in this version: it would remove every managed rule. To do that on purpose, add the line \"{ALLOW_EMPTY}\""
        ));
    }
    Ok(Accepted { rules: module.loaded_count(), warnings })
}

/// The first few lines of a list, and how many more there are.
fn summary(lines: impl ExactSizeIterator<Item = String>) -> String {
    const SHOWN: usize = 5;
    let more = lines.len().saturating_sub(SHOWN);
    let mut text = lines.take(SHOWN).collect::<Vec<_>>().join("; ");
    if more > 0 {
        text.push_str(&format!("; and {more} more"));
    }
    text
}

/// Overwrite `path` atomically: write a sibling temp file, then rename it over the target (an atomic
/// replace on the same filesystem, cross-platform) so the WAF never reloads a half-written file.
pub fn write_atomic(path: &Path, content: &str) -> io::Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let stem = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "managed".into());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".{stem}.tmp.{}.{nanos}", std::process::id()));
    if let Err(e) = std::fs::write(&tmp, content) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Run the configured reload command through the shell (so operators can use pidfile substitution,
/// `systemctl reload`, etc.). A non-zero exit is an error.
pub async fn run_reload_command(cmd: &str) -> Result<(), String> {
    #[cfg(unix)]
    let mut command = {
        let mut c = tokio::process::Command::new("sh");
        c.arg("-c").arg(cmd);
        c
    };
    #[cfg(windows)]
    let mut command = {
        let mut c = tokio::process::Command::new("cmd");
        c.arg("/C").arg(cmd);
        c
    };
    let status = command.status().await.map_err(|e| format!("spawn reload_command: {e}"))?;
    if !status.success() {
        return Err(format!("reload_command exited with {status}"));
    }
    Ok(())
}

/// A thin HTTP client for the control plane's rule endpoints, carrying the service token as a bearer.
pub struct AgentClient {
    http: reqwest::Client,
    base: String,
    token: Option<String>,
}

impl AgentClient {
    /// Build a client for the control plane at `base` (e.g. `http://127.0.0.1:9600`).
    pub fn new(base: impl Into<String>, token: Option<String>) -> Self {
        Self { http: reqwest::Client::new(), base: base.into(), token }
    }

    fn auth(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let rb = rb.timeout(REQUEST_TIMEOUT);
        match &self.token {
            Some(t) => rb.bearer_auth(t),
            None => rb,
        }
    }

    /// `GET /api/rules/current`.
    pub async fn fetch_current(&self) -> Result<CurrentRule, String> {
        let resp = self
            .auth(self.http.get(format!("{}/api/rules/current", self.base)))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        resp.json::<CurrentRule>().await.map_err(|e| e.to_string())
    }

    /// `POST /api/rules/status` — report the applied version + outcome for this node, and how often
    /// to expect a report, so the control plane can tell a quiet node from a dead agent.
    pub async fn report_status(
        &self,
        config: &AgentConfig,
        version: Option<i64>,
        status: &str,
        detail: &str,
    ) -> Result<(), String> {
        let body = serde_json::json!({
            "node": config.node_name,
            "version": version,
            "status": status,
            "detail": detail,
            "poll_interval_seconds": config.poll_interval().as_secs(),
        });
        let resp = self
            .auth(self.http.post(format!("{}/api/rules/status", self.base)).json(&body))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        Ok(())
    }
}

/// One poll cycle: fetch the current version; if the WAF was not reloaded with it yet, pre-validate it
/// and — only if valid — write it and run `reload` (a SIGHUP/`reload_command` in production, or an
/// in-process `reload_from` in tests). Then report where the node stands, **also when nothing changed**:
/// the report is the proof that the agent is alive, and corrects whatever the previous one said.
/// `reload` is injected so the same orchestration serves both. Never panics.
pub async fn poll_once<F, Fut>(
    client: &AgentClient,
    config: &AgentConfig,
    state: &mut AgentState,
    reload: F,
) -> PollOutcome
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let current = match client.fetch_current().await {
        Ok(c) => c,
        Err(e) => return PollOutcome::Error(format!("fetch current: {e}")),
    };
    let outcome = match current.version {
        None => PollOutcome::Unchanged, // nothing published yet
        Some(version) if state.applied == Some(version) && !state.reload_failed => PollOutcome::Unchanged,
        Some(version) => {
            apply(version, &current.content.unwrap_or_default(), Path::new(&config.managed_file), state, reload).await
        }
    };
    let (status, detail) = match &outcome {
        PollOutcome::Unchanged if current.version.is_none() => ("waiting", "no version published yet".to_string()),
        PollOutcome::Unchanged | PollOutcome::Applied(_) => ("applied", state.warnings.clone()),
        PollOutcome::Rejected { version, reason } => ("rejected", format!("v{version}: {reason}")),
        PollOutcome::Error(e) => ("error", e.clone()),
    };
    if let Err(e) = client.report_status(config, state.applied, status, &detail).await {
        tracing::warn!(status, error = %e, "could not report to the control plane; the next poll tries again");
    }
    outcome
}

/// Validate `content`, write it and reload the WAF, keeping `state` true at every step.
async fn apply<F, Fut>(version: i64, content: &str, managed_file: &Path, state: &mut AgentState, reload: F) -> PollOutcome
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    // Reject BEFORE touching the WAF: it would load whatever part of the text it understands.
    let accepted = match validate_ruleset(content) {
        Ok(a) => a,
        Err(reason) => return PollOutcome::Rejected { version, reason },
    };
    if let Err(e) = write_atomic(managed_file, content) {
        return PollOutcome::Error(format!("write {}: {e}", managed_file.display()));
    }
    state.reload_failed = true; // until the reload says otherwise
    if let Err(e) = reload().await {
        return PollOutcome::Error(format!("reload: {e}"));
    }
    *state = AgentState {
        applied: Some(version),
        warnings: summary(accepted.warnings.into_iter()),
        reload_failed: false,
    };
    if !state.warnings.is_empty() {
        tracing::warn!(version, warnings = %state.warnings, "some lines of the ruleset have no effect");
    }
    PollOutcome::Applied(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_accepts_supported_rule() {
        let ok = "SecRule ARGS \"@rx (?i)bespoketoken\" \"id:9001,phase:2,severity:CRITICAL,block\"";
        assert_eq!(validate_ruleset(ok), Ok(Accepted { rules: 1, warnings: vec![] }));
    }

    #[test]
    fn validate_refuses_no_rules_unless_asked() {
        let removed = "SecRule ARGS \"@rx x\" \"id:1\"\nSecRuleRemoveById 1";
        for text in ["", "# nothing here\n", "SecMarker END", removed] {
            let reason = validate_ruleset(text).unwrap_err();
            assert!(reason.contains(ALLOW_EMPTY), "the reason must say how to do it on purpose: {reason}");
        }
        let asked = validate_ruleset("# Emergency: no managed rules\n  # allow-empty-ruleset\r\n").unwrap();
        assert_eq!(asked.rules, 0);
        // The line excuses the absence of rules, not a text that is wrong.
        assert!(validate_ruleset("# allow-empty-ruleset\nthis is not a rule").is_err());
    }

    #[test]
    fn validate_warns_about_lines_that_take_nothing_away() {
        let text = "SecRule ARGS \"@rx x\" \"id:1\"\nSecMarker END\nSecRuleRemoveById 942100";
        assert_eq!(
            validate_ruleset(text),
            Ok(Accepted {
                rules: 1,
                warnings: vec![
                    "line 2: SecMarker has no effect".to_string(),
                    "line 3: SecRuleRemoveById 942100 matches no rule in this ruleset".to_string(),
                ],
            })
        );
    }

    #[test]
    fn validate_lists_problems_in_line_order_and_counts_the_rest() {
        // A rule outside the subset on line 2, between lines the parser ignores.
        let text = "one\nSecRule ARGS \"@rx x\" \"phase:2\"\nthree\nfour\nfive\nsix\nseven";
        let reason = validate_ruleset(text).unwrap_err();
        assert!(reason.starts_with("line 1: unknown directive \"one\"; line 2: SecRule has no id"), "{reason}");
        assert!(reason.ends_with("line 5: unknown directive \"five\"; and 2 more"), "{reason}");
    }

    #[test]
    fn validate_rejects_outside_subset() {
        // Missing id → the whole rule is skipped by the parser → the agent rejects it.
        let bad = "SecRule ARGS \"@rx x\" \"phase:2,block\"";
        assert!(validate_ruleset(bad).is_err());
        // Invalid @rx regex → skipped → rejected.
        let bad_rx = "SecRule ARGS \"@rx (unclosed\" \"id:9002,phase:2,block\"";
        assert!(validate_ruleset(bad_rx).is_err());
    }

    #[test]
    fn write_atomic_creates_and_overwrites() {
        let dir = std::env::temp_dir().join(format!("waf-agent-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("managed.conf");

        write_atomic(&path, "first").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first");
        // Overwrite in place (atomic replace) — no leftover temp files.
        write_atomic(&path, "second").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "no temp files must remain");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
