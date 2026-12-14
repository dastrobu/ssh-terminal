//! Rendering of command outcomes as agent- and human-readable text.

use std::time::Duration;

use crate::ssh::RunOutcome;

const OMITTED_MARKER: &str = "[... output omitted ...]";

/// Format a command result: the retained combined output followed by a
/// single footer line summarizing the outcome.
pub fn render_result(outcome: &RunOutcome) -> String {
    let mut rendered = String::new();

    let output = &outcome.output;
    if output.trim().is_empty() {
        if outcome.output_omitted {
            rendered.push_str("(no retained output)\n");
        } else {
            rendered.push_str("(no output)\n");
        }
    } else {
        rendered.push_str(output);
        if !output.ends_with('\n') {
            rendered.push('\n');
        }
    }
    if outcome.output_omitted && !output.contains(OMITTED_MARKER) {
        rendered.push_str("[... output omitted by line selection or byte limit ...]\n");
    }

    rendered.push('\n');
    let directory = display_directory(&outcome.working_directory);
    match outcome.exit_code {
        _ if outcome.timed_out => {
            rendered.push_str(&format!(
                "[timed out after {} on {} in {directory}; the command was aborted]",
                format_duration(outcome.timeout),
                outcome.host,
            ));
        }
        code if outcome.signal.is_some() => {
            rendered.push_str(&format!(
                "[terminated by signal SIG{} (exit code {code}) on {} in {directory}]",
                outcome.signal.as_deref().unwrap_or_default(),
                outcome.host,
            ));
        }
        255 => {
            rendered.push_str(&format!(
                "[exit code 255 on {} in {directory}; SSH may have failed, or the \
                 remote command may have exited 255; check the output]",
                outcome.host,
            ));
        }
        code => {
            rendered.push_str(&format!(
                "[exit code {code} on {} in {directory}]",
                outcome.host,
            ));
        }
    }

    rendered
}

/// Render a working directory for footer output, falling back to a
/// placeholder when no directory was resolved (command ran in the remote
/// home).
fn display_directory(directory: &str) -> &str {
    if directory.trim().is_empty() {
        "the remote home directory"
    } else {
        directory
    }
}

/// Format a duration the way Go's `time.Duration` prints it (`2m0s`, `1.5s`,
/// `500ms`), so messages match across tools.
pub fn format_duration(duration: Duration) -> String {
    if duration.is_zero() {
        return "0s".to_string();
    }
    if duration < Duration::from_secs(1) {
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        if nanos % 1_000_000 == 0 {
            return format!("{}ms", nanos / 1_000_000);
        }
        if nanos % 1_000 == 0 {
            return format!("{}µs", nanos / 1_000);
        }
        return format!("{nanos}ns");
    }
    if duration < Duration::from_secs(60) {
        return format_seconds(duration.as_secs(), duration.subsec_nanos());
    }
    let hours = duration.as_secs() / 3600;
    let minutes = (duration.as_secs() % 3600) / 60;
    let seconds = duration.as_secs() % 60;
    let mut formatted = String::new();
    if hours > 0 {
        formatted.push_str(&format!("{hours}h"));
    }
    if hours > 0 || minutes > 0 {
        formatted.push_str(&format!("{minutes}m"));
    }
    formatted.push_str(&format_seconds(seconds, duration.subsec_nanos()));
    formatted
}

fn format_seconds(seconds: u64, nanos: u32) -> String {
    if nanos == 0 {
        return format!("{seconds}s");
    }
    let fraction = format!("{nanos:09}")
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string();
    format!("{seconds}.{fraction}s")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(exit_code: i32) -> RunOutcome {
        RunOutcome {
            host: "dev".to_string(),
            working_directory: "/home/agent/proj".to_string(),
            exit_code,
            signal: None,
            output: String::new(),
            output_omitted: false,
            timed_out: false,
            timeout: Duration::from_secs(120),
        }
    }

    #[test]
    fn footer_for_success() {
        let mut outcome = outcome(0);
        outcome.output = "hello\n".to_string();
        let rendered = render_result(&outcome);
        assert_eq!(
            rendered,
            "hello\n\n[exit code 0 on dev in /home/agent/proj]\n".trim_end()
        );
        assert!(rendered.ends_with("[exit code 0 on dev in /home/agent/proj]"));
    }

    #[test]
    fn footer_for_timeout() {
        let mut outcome = outcome(-1);
        outcome.timed_out = true;
        outcome.timeout = Duration::from_secs(90);
        let rendered = render_result(&outcome);
        assert!(
            rendered.contains(
                "[timed out after 1m30s on dev in /home/agent/proj; the command was aborted]"
            ),
            "{rendered}"
        );
    }

    #[test]
    fn footer_for_255_mentions_ambiguity() {
        let rendered = render_result(&outcome(255));
        assert!(
            rendered.contains("SSH may have failed, or the remote command may have exited 255"),
            "{rendered}"
        );
    }

    #[test]
    fn footer_for_signal_names_it() {
        let mut outcome = outcome(137);
        outcome.signal = Some("KILL".to_string());
        let rendered = render_result(&outcome);
        assert!(
            rendered.ends_with(
                "[terminated by signal SIGKILL (exit code 137) on dev in /home/agent/proj]"
            ),
            "{rendered}"
        );
    }

    #[test]
    fn empty_output_variants() {
        let rendered = render_result(&outcome(0));
        assert!(rendered.starts_with("(no output)\n"), "{rendered}");

        let mut omitted = outcome(0);
        omitted.output_omitted = true;
        let rendered = render_result(&omitted);
        assert!(rendered.starts_with("(no retained output)\n"), "{rendered}");
    }

    #[test]
    fn omission_marker_is_not_duplicated() {
        let mut outcome = outcome(0);
        outcome.output = "a\n\n[... output omitted ...]\n\nb\n".to_string();
        outcome.output_omitted = true;
        let rendered = render_result(&outcome);
        assert_eq!(rendered.matches(OMITTED_MARKER).count(), 1);
    }

    #[test]
    fn remote_home_is_named_in_footer() {
        let mut outcome = outcome(0);
        outcome.working_directory = String::new();
        let rendered = render_result(&outcome);
        assert!(
            rendered.contains("in the remote home directory]"),
            "{rendered}"
        );
    }

    #[test]
    fn duration_formatting_matches_go_style() {
        assert_eq!(format_duration(Duration::from_secs(120)), "2m0s");
        assert_eq!(format_duration(Duration::from_secs(90)), "1m30s");
        assert_eq!(format_duration(Duration::from_secs(3661)), "1h1m1s");
        assert_eq!(format_duration(Duration::from_millis(1500)), "1.5s");
        assert_eq!(format_duration(Duration::from_millis(500)), "500ms");
        assert_eq!(format_duration(Duration::from_secs(45)), "45s");
    }
}
