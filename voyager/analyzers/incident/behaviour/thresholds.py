"""The behaviour thresholds (labels only), the calibration note and their plain words for Scope and limits."""
from __future__ import annotations

# ---------------------------------------------------------------- named behavioural thresholds (labels only)
BASELINE_MIN_PRIOR_BINS = 4             # minimum prior active time bins before a baseline is established
BASELINE_MIN_PRIOR_SPAN_S = 3600        # minimum prior activity span (1 hour) before comparing against baseline
RARE_PEER_MIN_COUNT = 3                 # minimum peer entities in the same type cohort for peer comparison
RARE_MAD_MULTIPLIER = 3.0               # median + 3*MAD volume threshold for describing unusually high activity
COMMUNITY_MIN_SHARED_NEIGHBOURS = 2     # minimum shared neighbours before grouping entities into one community
PERIODIC_JITTER_FRACTION = 0.20         # +/-20% interval tolerance around median gap for repeating schedules
PERIODIC_MIN_OCCURRENCES = 3            # minimum prior occurrences before describing activity as periodic
HUB_MIN_PRIOR_NEIGHBOURS = 8            # minimum prior distinct neighbours for describing a hub/shared host
ROLE_CHANGE_MIN_PRIOR_EVENTS = 2        # minimum prior directed events before flagging a role change
SEQUENCE_MIN_PRIOR_TRANSITIONS = 2      # minimum prior ordered transitions before flagging a novel transition
RATE_MIN_PRIOR_WINDOWS = 3              # minimum same-length prior windows before flagging a sudden rate change
RATE_MAD_MULTIPLIER = 3.0               # median + 3*MAD rate jump threshold across same-length prior windows

CALIBRATION_NOTE = (
    "No independently labelled cases are available, so confidence levels are not calibrated (gap); "
    "they reflect structured rule checks (observed effects, independent sources, contradictions, "
    "prerequisites, and coverage) rather than a numerical likelihood."
)


def scope_criteria() -> list[tuple[str, str]]:
    """Plain-language behavioural threshold criteria and the single calibration note for Scope and limits."""
    from voyager.mapper_store import ROLE_PROBE_EARLY_STOP_MISSES
    span_hr = BASELINE_MIN_PRIOR_SPAN_S // 3600
    jitter_pct = int(round(PERIODIC_JITTER_FRACTION * 100))
    return [
        (
            "Criterion: Behavioural baseline",
            f"a baseline needs at least {'an hour' if span_hr == 1 else f'{span_hr} hours'} of earlier activity "
            f"across at least {BASELINE_MIN_PRIOR_BINS} prior time bins before an event; peer volume comparisons "
            f"need at least {RARE_PEER_MIN_COUNT} peer entities and flag activity above the median plus "
            f"{RARE_MAD_MULTIPLIER:g} median absolute deviations; working communities require at least "
            f"{COMMUNITY_MIN_SHARED_NEIGHBOURS} shared neighbours; repeating schedules need at least "
            f"{PERIODIC_MIN_OCCURRENCES} earlier occurrences within plus or minus {jitter_pct} percent of the "
            f"median interval; shared hosts with at least {HUB_MIN_PRIOR_NEIGHBOURS} prior neighbours are not "
            f"treated as routine shared infrastructure if they already showed an earlier compromise; role changes "
            f"require at least {ROLE_CHANGE_MIN_PRIOR_EVENTS} earlier directed observations; role probing stops "
            f"early per source tag after {ROLE_PROBE_EARLY_STOP_MISSES} consecutive unrecognised events and reports "
            f"early stops and read errors in coverage; novel sequences require at least "
            f"{SEQUENCE_MIN_PRIOR_TRANSITIONS} earlier ordered transitions; relationship rate changes compare "
            f"against at least {RATE_MIN_PRIOR_WINDOWS} earlier same-length windows and flag jumps above the median "
            f"plus {RATE_MAD_MULTIPLIER:g} median absolute deviations. "
            f"These criteria only choose descriptive labels and never remove evidence from inference.",
        ),
        (
            "Criterion: Explanation confidence",
            "explanations are ranked in fixed order by fewest fatal contradictions, fewest missing prerequisites, "
            "most observed effects, and most independent corroborating sources (distinct index and sourcetype or "
            "reporting host); forwarded copies across different index and sourcetype pairs collapse to one origin "
            "while separate events in the same second on the same source stay distinct; tied rivals are reported "
            "as unknown.",
        ),
        ("Calibration", CALIBRATION_NOTE),
    ]
