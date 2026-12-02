//! Turns a list of indicators into an explainable verdict.

use crate::model::{Assessment, Indicator, RiskLevel};

/// Combine indicators into an [`Assessment`].
///
/// The score is a simple sum clamped to 0..=100. Indicators are sorted so the
/// strongest evidence of risk is shown first. The summary never claims an item
/// is "safe" — only that no indicators were found by this check.
pub fn assess(mut indicators: Vec<Indicator>) -> Assessment {
    indicators.sort_by_key(|i| std::cmp::Reverse(i.weight));
    let score = indicators
        .iter()
        .map(|i| i.weight)
        .sum::<i32>()
        .clamp(0, 100);
    let level = RiskLevel::from_score(score);

    let top: Vec<&str> = indicators
        .iter()
        .filter(|i| i.weight > 0)
        .take(3)
        .map(|i| i.title.as_str())
        .collect();
    let summary = match level {
        // A clean score can still carry minor indicators (or ones offset by a
        // signature). Name them rather than claim none were found.
        RiskLevel::Clean if !top.is_empty() => format!(
            "Only minor risk indicators: {}. That is not a guarantee the item is harmless.",
            top.join("; ")
        ),
        RiskLevel::Clean => {
            "No risk indicators were found by this check. That is not a guarantee the item is harmless.".to_string()
        }
        _ => format!("{}: {}.", level.label(), top.join("; ")),
    };

    Assessment {
        score,
        level,
        summary,
        indicators,
    }
}

/// Mark an existing assessment as overridden by a user trust decision.
pub fn trusted_override(mut a: Assessment) -> Assessment {
    a.level = RiskLevel::Trusted;
    a.summary =
        "You marked this file as trusted. Orvex will not alert on it unless the file changes."
            .into();
    a
}

/// Merge two assessments (e.g. file + command line) into one.
pub fn merge(a: Assessment, b: Vec<Indicator>) -> Assessment {
    if a.level == RiskLevel::Trusted {
        return a;
    }
    let mut all = a.indicators;
    all.extend(b);
    assess(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::IndicatorKind;

    #[test]
    fn empty_is_clean_not_safe() {
        let a = assess(vec![]);
        assert_eq!(a.level, RiskLevel::Clean);
        assert!(!a.summary.to_lowercase().contains(" safe"));
    }

    #[test]
    fn clean_with_minor_indicators_names_them() {
        let a = assess(vec![Indicator::new(
            IndicatorKind::Persistence,
            10,
            "Points to a file that doesn't exist",
            "",
        )]);
        assert_eq!(a.level, RiskLevel::Clean);
        assert!(!a.summary.starts_with("No risk indicators"));
        assert!(a.summary.contains("Points to a file that doesn't exist"));
        assert!(!a.summary.to_lowercase().contains(" safe"));

        // Offset by a signature: still clean, still named.
        let b = assess(vec![
            Indicator::new(IndicatorKind::Signature, -30, "Signed by Microsoft", ""),
            Indicator::new(IndicatorKind::Location, 10, "Located in Downloads", ""),
        ]);
        assert_eq!(b.score, 0);
        assert!(b.summary.contains("Located in Downloads"));
        assert!(!b.summary.contains("Signed by"));
    }

    #[test]
    fn score_clamps_and_sorts() {
        let a = assess(vec![
            Indicator::new(IndicatorKind::Signature, -30, "signed", ""),
            Indicator::new(IndicatorKind::Name, 90, "masquerade", ""),
            Indicator::new(IndicatorKind::Location, 40, "temp", ""),
        ]);
        assert_eq!(a.score, 100);
        assert_eq!(a.level, RiskLevel::Critical);
        assert_eq!(a.indicators[0].title, "masquerade");
    }

    #[test]
    fn negative_never_below_zero() {
        let a = assess(vec![Indicator::new(
            IndicatorKind::Signature,
            -50,
            "ms",
            "",
        )]);
        assert_eq!(a.score, 0);
    }
}
