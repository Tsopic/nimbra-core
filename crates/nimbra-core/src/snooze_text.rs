//! A snooze (or send later) time typed in words or shorthand, as the Mac's Snooze menu reads
//! it: `mon 4pm`, `7d`, `nw`, `2027-01-15`, and the like. What it understood is a time and
//! a `Label` that says it, which each app puts in its own words and language.
//!
//! Understands common shorthands and combinations, such as:
//! - Weekdays: `mon`, `fri`, `next mon`, `next fri`, `mon 4pm`
//! - Day shortcuts: `t` / `tmrw` / `tomorrow`, `tod` / `today`, `we` / `weekend`,
//!   `nw` / `next week`, `nm` / `next month`, `ny` / `next year`
//! - Clock times & parts of day: `4pm` (today if ahead, else tomorrow), `16:30`, `noon`,
//!   `tonight`, `evening`, `eod`, `eow`, `eom`
//! - Relative durations: `10m` / `10min` (minutes), `1h` / `1.5h` / `1h30m` (hours), `7d`
//!   (days), `2w` (weeks), `10mo` / `10 months` (months), `1y` (years), with optional `in `
//!   prefix and optional time of day (`7d 4pm`)
//! - Calendar dates: `jan 5`, `5 jan`, `dec 25 2027`, `12/25`, `2027-01-15`, `15th`
//!
//! The words are English; the numbers with a unit (`7d`, `2w`, `1h`, `30min`), clock times
//! (`16:30`) and ISO dates (`2027-01-15`) read the same in every language. Whether a slash
//! date puts the month first is the app's language's to say (`month_first`).

use chrono::{
    DateTime, Datelike, Days, Duration, Local, LocalResult, Months, NaiveDate, TimeZone, Timelike,
    Weekday,
};

use crate::snooze::parse_time;

/// The longest text read: more is not a time (a paste of something else).
const MAX_INPUT: usize = 64;
/// The most amounts one duration adds up (`1w 2d 3h`).
const MAX_PARTS: usize = 6;

/// When a day or date typed without a time comes back, and what "morning" means: 9:00, as
/// `nimbra_core::snooze::quick_times` and `Nimbra::snooze_time` have it.
const DEFAULT_TIME: (u32, u32) = (9, 0);
const NOON_TIME: (u32, u32) = (12, 0);
const AFTERNOON_TIME: (u32, u32) = (13, 0);
const EOD_TIME: (u32, u32) = (17, 0);
const EVENING_TIME: (u32, u32) = (18, 0);
const NIGHT_TIME: (u32, u32) = (20, 0);

/// A snooze time understood from what the user typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSnooze {
    /// What was understood, for the app to say in its words ("Monday next week", "In 10
    /// months", "Today, 4:00 PM").
    pub label: Label,
    /// The resolved local date and time, strictly after `now`.
    pub when: DateTime<Local>,
}

/// What a typed time was understood as, for the app to put in words. Times of day are
/// `(hour, minute)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Label {
    /// "In 10 minutes".
    InMinutes(i64),
    /// "In 2 hours".
    InHours(i64),
    /// "In 1h 30min".
    InHoursMinutes { hours: i64, minutes: i64 },
    /// "In 7 days".
    InDays(i64),
    /// "In 2 weeks".
    InWeeks(u32),
    /// "In 10 months".
    InMonths(u32),
    /// "In 1 year".
    InYears(u32),
    /// "Later today".
    LaterToday,
    /// "In three hours".
    InThreeHours,
    /// "Today, 4:00 PM".
    TodayAt((u32, u32)),
    /// "Tomorrow, 4:00 PM".
    TomorrowAt((u32, u32)),
    /// "Tomorrow".
    Tomorrow,
    /// "Tomorrow evening".
    TomorrowEvening,
    /// "This afternoon".
    ThisAfternoon,
    /// "This evening".
    ThisEvening,
    /// "Tonight".
    Tonight,
    /// "End of day".
    EndOfDay,
    /// "End of week".
    EndOfWeek,
    /// "End of month".
    EndOfMonth,
    /// "This weekend".
    ThisWeekend,
    /// "Next weekend".
    NextWeekend,
    /// "Next week".
    NextWeek,
    /// "Next month".
    NextMonth,
    /// "Next year".
    NextYear,
    /// The weekday of `date` next week: "Monday next week".
    NextWeekday(NaiveDate),
    /// The weekday of `date`, this week: "Friday".
    Weekday(NaiveDate),
    /// A calendar date: its weekday and date, with its year when `with_year` (another year
    /// than now's).
    Date { date: NaiveDate, with_year: bool },
}

/// Parses a user-typed snooze expression relative to `now`. Returns `None` when empty,
/// unrecognized, in the past, or longer than `MAX_INPUT`. `month_first`: a slash date
/// (`1/2`) is month then day, as in the app's language (English), else day then month.
pub fn parse(input: &str, now: DateTime<Local>, month_first: bool) -> Option<ParsedSnooze> {
    if input.trim().chars().count() > MAX_INPUT {
        return None;
    }
    let cleaned = normalize(input);
    if cleaned.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = cleaned.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }

    // 1. Relative durations (`7d`, `1h`, `10m`, `10mo`, `10 months`, `10min`, `in 2 weeks`,
    //    `1h30min`, `half an hour`, `7d 4pm`, etc.).
    if let Some(parsed) = parse_relative(&tokens, now) {
        return Some(parsed);
    }

    // 2. Named time-of-day & end-of-period shortcuts (`later`, `tonight`, `evening`, `eod`,
    //    `eow`, `eom`, `morning`, `afternoon`, `noon`, `midnight`).
    if let Some(parsed) = parse_standalone_period(&tokens, now) {
        return Some(parsed);
    }

    // 3. Standalone clock time (`4pm`, `4:30 pm`, `16:00`, `4`, `at 4pm`, `@4pm`).
    if let Some(parsed) = parse_standalone_clock(&tokens, now) {
        return Some(parsed);
    }

    // 4. Pure date / day expression with default time (`mon`, `t`, `nw`, `next week`, `we`,
    //    `weekend`, `jan 5`, `dec 25 2027`, `12/25`, `2027-01-15`, `15th`).
    //    Checked before splitting off a trailing time so `jan 4` is January 4, not Jan at 4pm.
    if let Some(parsed) = parse_date_with_time(&tokens, None, now, month_first) {
        return Some(parsed);
    }

    // 5. Date/day + time in either order (`mon 4pm`, `mon at 4:30 pm`, `t evening`,
    //    `4pm tomorrow`, `10am next week`, `jan 5 at 2pm`, `mon 4`).
    if let Some((date_tokens, tod)) = split_time(&tokens)
        && let Some(parsed) = parse_date_with_time(date_tokens, Some(tod), now, month_first)
    {
        return Some(parsed);
    }

    None
}

/// Lowercases and replaces commas with spaces so `"mon, 4pm"` and `"jan 5, 2027"` tokenize cleanly.
fn normalize(input: &str) -> String {
    input
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c == ',' { ' ' } else { c })
        .collect()
}

/// Converts a local `(date, (hour, minute))` to a `DateTime<Local>` (`resolve`).
fn local_at(date: NaiveDate, time: (u32, u32)) -> Option<DateTime<Local>> {
    resolve(&Local, date, time)
}

/// `date` at `(hour, minute)` in `zone`. In the hour the clocks go back, the first of the
/// two; in the hour they skip when they go forward, the first minute after it (2:30 on
/// that night is 3:00). `None` only for a time that is not one.
fn resolve<Tz: TimeZone>(
    zone: &Tz,
    date: NaiveDate,
    (hour, minute): (u32, u32),
) -> Option<DateTime<Tz>> {
    let at = date.and_hms_opt(hour, minute, 0)?;
    match zone.from_local_datetime(&at) {
        LocalResult::Single(when) => Some(when),
        LocalResult::Ambiguous(first, second) => Some(first.min(second)),
        // Gaps are an hour, sometimes half of one, never more than a few.
        LocalResult::None => (1..=4 * 60).find_map(|step| {
            let later = at.checked_add_signed(Duration::minutes(step))?;
            zone.from_local_datetime(&later).earliest()
        }),
    }
}

/// Converts a local `(date, time)` to a `DateTime<Local>` only if it is strictly after `now`.
fn future_at(date: NaiveDate, time: (u32, u32), now: DateTime<Local>) -> Option<DateTime<Local>> {
    let when = local_at(date, time)?;
    (when > now).then_some(when)
}

/// Next occurrence of `time`: today if still strictly ahead of `now`, otherwise tomorrow.
fn today_or_tomorrow(time: (u32, u32), now: DateTime<Local>) -> Option<(DateTime<Local>, bool)> {
    let today = now.date_naive();
    if let Some(when) = future_at(today, time, now) {
        Some((when, true))
    } else {
        let when = future_at(today.checked_add_days(Days::new(1))?, time, now)?;
        Some((when, false))
    }
}

/// Forms to type, for the field's placeholder (`short`) and the hint under it. In English
/// (`english`) its words too; every other language only what reads the same in all of
/// them (numbers with a unit, a 24-hour time, an ISO date), never a slash date or a word.
pub fn examples_in(english: bool, short: bool, now: DateTime<Local>) -> String {
    let date = format!("{}-01-15", now.year() + 1);
    match (english, short) {
        (true, true) => "mon 4pm, 7d".to_string(),
        (true, false) => format!("mon, t 4pm, 7d, 30min, nw, {date}"),
        (false, true) => "7d, 16:30".to_string(),
        (false, false) => format!("7d, 2w, 1h, 30min, 16:30, {date}"),
    }
}

// ------------------------------------------------------------------ relative durations

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit {
    Minute,
    Hour,
    Day,
    Week,
    Month,
    Year,
}

#[derive(Clone, Copy, Debug)]
struct Component {
    amount: u32,
    /// Extra minutes from a fractional hour (e.g. `1.5h` -> `amount = 1, extra_mins = 30`).
    extra_mins: u32,
    unit: Unit,
}

/// Classifies a duration unit token. `m` is minutes (`10m`, `1h30m`), as in most apps'
/// shorthands; months need `mo` or more (`10mo`). `mon` is Monday, never months.
fn parse_unit(word: &str) -> Option<Unit> {
    match word {
        "m" | "min" | "mins" | "minute" | "minutes" | "mi" => Some(Unit::Minute),
        "mo" | "mos" | "month" | "months" => Some(Unit::Month),
        "h" | "hr" | "hrs" | "hour" | "hours" => Some(Unit::Hour),
        "d" | "day" | "days" => Some(Unit::Day),
        "w" | "wk" | "wks" | "week" | "weeks" => Some(Unit::Week),
        "y" | "yr" | "yrs" | "year" | "years" => Some(Unit::Year),
        _ => None,
    }
}

fn word_number(word: &str) -> Option<u32> {
    match word {
        "a" | "an" | "one" => Some(1),
        "two" | "couple" => Some(2),
        "three" | "few" => Some(3),
        "four" => Some(4),
        "five" => Some(5),
        "six" => Some(6),
        "seven" => Some(7),
        "eight" => Some(8),
        "nine" => Some(9),
        "ten" => Some(10),
        "eleven" => Some(11),
        "twelve" => Some(12),
        _ => None,
    }
}

fn parse_amount(word: &str) -> Option<(u32, Option<f64>)> {
    if let Some(n) = word_number(word) {
        return Some((n, None));
    }
    if word.contains('.') {
        let v: f64 = word.parse().ok()?;
        if v.is_finite() && v > 0.0 && v <= 8_760.0 {
            return Some((0, Some(v)));
        }
        return None;
    }
    let n: u32 = word.parse().ok()?;
    (n > 0).then_some((n, None))
}

fn unit_in_range(unit: Unit, amount: u32) -> bool {
    match unit {
        Unit::Minute => (1..=525_600).contains(&amount),
        Unit::Hour => (1..=87_600).contains(&amount),
        Unit::Day => (1..=36_500).contains(&amount),
        Unit::Week => (1..=5_200).contains(&amount),
        Unit::Month => (1..=1_200).contains(&amount),
        Unit::Year => (1..=100).contains(&amount),
    }
}

/// Splits a glued compound duration token like `"1h30min"`, `"1h30m"`, `"10mo"`, `"1.5h"`
/// into one or more `Component`s.
fn parse_glued_components(token: &str) -> Option<Vec<Component>> {
    let bytes = token.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return None;
    }
    let mut i = 0;
    let mut parts = Vec::new();
    while i < bytes.len() {
        if parts.len() == MAX_PARTS {
            return None;
        }
        let num_start = i;
        let mut saw_dot = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() {
                i += 1;
            } else if b == b'.' && !saw_dot && i > num_start {
                saw_dot = true;
                i += 1;
            } else {
                break;
            }
        }
        if i == num_start {
            return None;
        }
        let num_str = &token[num_start..i];
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        if i == unit_start {
            return None;
        }
        let unit_str = &token[unit_start..i];
        let unit = parse_unit(unit_str)?;
        parts.push(build_component(num_str, unit)?);
    }
    (!parts.is_empty()).then_some(parts)
}

fn build_component(num_str: &str, unit: Unit) -> Option<Component> {
    let (int_val, frac_val) = parse_amount(num_str)?;
    if let Some(f) = frac_val {
        if unit != Unit::Hour {
            return None;
        }
        let total_mins = (f * 60.0).round() as u32;
        if total_mins == 0 || total_mins > 525_600 {
            return None;
        }
        return Some(Component {
            amount: total_mins / 60,
            extra_mins: total_mins % 60,
            unit: Unit::Hour,
        });
    }
    if !unit_in_range(unit, int_val) {
        return None;
    }
    Some(Component {
        amount: int_val,
        extra_mins: 0,
        unit,
    })
}

fn parse_relative(tokens: &[&str], now: DateTime<Local>) -> Option<ParsedSnooze> {
    let mut rest = tokens;
    let had_in = rest.first() == Some(&"in");
    if had_in {
        rest = &rest[1..];
    }
    if rest.is_empty() {
        return None;
    }

    // Special phrases: "half an hour", "half hour", "half hr".
    if rest == ["half", "an", "hour"]
        || rest == ["half", "hour"]
        || rest == ["half", "hr"]
        || rest == ["half", "a", "hour"]
    {
        let when = now.checked_add_signed(Duration::minutes(30))?;
        return Some(ParsedSnooze {
            label: Label::InMinutes(30),
            when,
        });
    }

    // Parse leading duration components, leaving any trailing time-of-day (`7d 4pm`,
    // `in 2 days at 3pm`, `1w morning`).
    let mut parts: Vec<Component> = Vec::new();
    let mut idx = 0;

    while idx < rest.len() {
        if parts.len() > MAX_PARTS {
            return None;
        }
        let tok = rest[idx];
        // Allow connector between duration components ("1 hour and 30 minutes", "1h + 30min").
        if !parts.is_empty() && matches!(tok, "and" | "&" | "+") {
            idx += 1;
            continue;
        }
        // Glued token like `7d`, `10min`, `10m`, `1h30min`.
        if let Some(glued) = parse_glued_components(tok) {
            parts.extend(glued);
            idx += 1;
            continue;
        }
        // Two-token `<amount> <unit>` like `10 months`, `2 weeks`, `a week`, `an hour`.
        if idx + 1 < rest.len()
            && let Some(unit) = parse_unit(rest[idx + 1])
            && let Some(component) = build_component(tok, unit)
        {
            parts.push(component);
            idx += 2;
            continue;
        }
        break;
    }

    if parts.is_empty() || parts.len() > MAX_PARTS {
        return None;
    }

    let trailing = &rest[idx..];
    let explicit_time = if trailing.is_empty() {
        None
    } else {
        Some(parse_trailing_time(trailing)?)
    };

    let has_subday = parts
        .iter()
        .any(|c| matches!(c.unit, Unit::Minute | Unit::Hour));
    let has_date = parts
        .iter()
        .any(|c| matches!(c.unit, Unit::Day | Unit::Week | Unit::Month | Unit::Year));

    // A trailing clock time only makes sense with date-level units (`7d 4pm`), not `10min 4pm`.
    if explicit_time.is_some() && has_subday && !has_date {
        return None;
    }

    // The days, weeks, months and years first, then the hours and minutes on top.
    let mut date = now.date_naive();
    for c in &parts {
        date = match c.unit {
            Unit::Day => date.checked_add_days(Days::new(c.amount.into()))?,
            Unit::Week => date.checked_add_days(Days::new(u64::from(c.amount) * 7))?,
            Unit::Month => date.checked_add_months(Months::new(c.amount))?,
            Unit::Year => date.checked_add_months(Months::new(c.amount.checked_mul(12)?))?,
            Unit::Minute | Unit::Hour => date,
        };
    }
    let minutes = subday_minutes(&parts)?;
    let when = if !has_date {
        now.checked_add_signed(Duration::minutes(minutes))?
    } else if !has_subday {
        let time = explicit_time.map_or(DEFAULT_TIME, |t| t.clock);
        future_at(date, time, now)?
    } else {
        // Mixed (`1d 2h`): that day at this time, then the hours and minutes.
        local_at(date, (now.hour(), now.minute()))?
            .checked_add_signed(Duration::minutes(minutes))?
    };

    let label = relative_label(&parts, when, now)?;
    Some(ParsedSnooze { label, when })
}

/// The hours and minutes of `parts` together, in minutes. `None` past what a duration can be.
fn subday_minutes(parts: &[Component]) -> Option<i64> {
    parts.iter().try_fold(0i64, |total, c| {
        let add = match c.unit {
            Unit::Minute => i64::from(c.amount),
            Unit::Hour => i64::from(c.amount) * 60 + i64::from(c.extra_mins),
            _ => 0,
        };
        total.checked_add(add)
    })
}

fn relative_label(
    parts: &[Component],
    when: DateTime<Local>,
    now: DateTime<Local>,
) -> Option<Label> {
    // Pure sub-day total (handles `1h`, `10min`, `1.5h`, `1h30m`, `1h 30min`).
    if parts
        .iter()
        .all(|c| matches!(c.unit, Unit::Minute | Unit::Hour))
    {
        let total_mins = subday_minutes(parts)?;
        return Some(if total_mins < 60 {
            Label::InMinutes(total_mins)
        } else if total_mins % 60 == 0 {
            Label::InHours(total_mins / 60)
        } else {
            Label::InHoursMinutes {
                hours: total_mins / 60,
                minutes: total_mins % 60,
            }
        });
    }

    // Single date-level component (`7d`, `2w`, `10mo`, `1y`).
    if let [c] = parts {
        return Some(match c.unit {
            Unit::Day => Label::InDays(c.amount.into()),
            Unit::Week => Label::InWeeks(c.amount),
            Unit::Month => Label::InMonths(c.amount),
            Unit::Year => Label::InYears(c.amount),
            Unit::Minute | Unit::Hour => return None,
        });
    }

    // Compound date duration (e.g. `1w 2d`, `1d 2h`): show the resolved day cleanly.
    let days = (when.date_naive() - now.date_naive()).num_days();
    Some(if days > 0 {
        Label::InDays(days)
    } else {
        Label::LaterToday
    })
}

// ------------------------------------------------------------------ time of day & clock

#[derive(Clone, Copy, Debug)]
struct TimeOfDay {
    clock: (u32, u32),
    kind: TimeKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimeKind {
    Clock,
    Morning,
    Afternoon,
    Evening,
    Night,
    Noon,
    Midnight,
}

fn parse_named_tod(tokens: &[&str]) -> Option<TimeOfDay> {
    match tokens {
        ["morning" | "morn"] => Some(TimeOfDay {
            clock: DEFAULT_TIME,
            kind: TimeKind::Morning,
        }),
        ["noon" | "midday"] => Some(TimeOfDay {
            clock: NOON_TIME,
            kind: TimeKind::Noon,
        }),
        ["afternoon" | "aft"] => Some(TimeOfDay {
            clock: AFTERNOON_TIME,
            kind: TimeKind::Afternoon,
        }),
        ["evening" | "eve"] | ["this", "evening"] => Some(TimeOfDay {
            clock: EVENING_TIME,
            kind: TimeKind::Evening,
        }),
        ["night" | "tonight"] => Some(TimeOfDay {
            clock: NIGHT_TIME,
            kind: TimeKind::Night,
        }),
        ["midnight"] => Some(TimeOfDay {
            clock: (0, 0),
            kind: TimeKind::Midnight,
        }),
        _ => None,
    }
}

/// Parses a clock time token or two-token pair like `"4pm"`, `"4", "pm"`, `"16:30"`, `"4"`.
/// Rejects bare 4-digit year-like numbers (`2026`, `2027`) without `:` or `am`/`pm`.
fn parse_clock_tokens(tokens: &[&str], allow_bare_hour: bool) -> Option<(u32, u32)> {
    let joined = match tokens {
        [one] => one.strip_prefix('@').unwrap_or(one).to_string(),
        [num, half @ ("am" | "pm" | "a" | "p" | "a.m." | "p.m.")] => {
            format!("{}{}", num.strip_prefix('@').unwrap_or(num), half)
        }
        _ => return None,
    };
    let s = joined.trim();
    if s.is_empty() {
        return None;
    }
    // Don't treat "noon"/"midnight" here; `parse_named_tod` handles them so their kind is known.
    if matches!(s, "noon" | "midnight") {
        return None;
    }
    let has_marker = s.contains(':')
        || s.ends_with('a')
        || s.ends_with('p')
        || s.ends_with("am")
        || s.ends_with("pm")
        || s.ends_with("a.m.")
        || s.ends_with("p.m.");
    if !has_marker {
        if !allow_bare_hour {
            return None;
        }
        // Only bare 1-2 digit hours (`4`, `14`, `08`), not 3-4 digit numbers like `2026`.
        if s.len() > 2 || !s.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
    }
    parse_time(s)
}

fn parse_tod_tokens(tokens: &[&str], allow_bare_hour: bool) -> Option<TimeOfDay> {
    if let Some(named) = parse_named_tod(tokens) {
        return Some(named);
    }
    let clock = parse_clock_tokens(tokens, allow_bare_hour)?;
    Some(TimeOfDay {
        clock,
        kind: TimeKind::Clock,
    })
}

fn parse_trailing_time(tokens: &[&str]) -> Option<TimeOfDay> {
    let rest = match tokens.first() {
        Some(&"at") => &tokens[1..],
        _ => tokens,
    };
    if rest.is_empty() {
        return None;
    }
    parse_tod_tokens(rest, true)
}

fn parse_standalone_clock(tokens: &[&str], now: DateTime<Local>) -> Option<ParsedSnooze> {
    let rest = match tokens.first() {
        Some(&"at") => &tokens[1..],
        _ => tokens,
    };
    let clock = parse_clock_tokens(rest, true)?;
    let (when, is_today) = today_or_tomorrow(clock, now)?;
    let label = if is_today {
        Label::TodayAt(clock)
    } else {
        Label::TomorrowAt(clock)
    };
    Some(ParsedSnooze { label, when })
}

fn parse_standalone_period(tokens: &[&str], now: DateTime<Local>) -> Option<ParsedSnooze> {
    let today = now.date_naive();
    match tokens {
        ["later" | "lt"] | ["later", "today"] => {
            if now.hour() < 17 {
                let when = future_at(today, EVENING_TIME, now)?;
                Some(ParsedSnooze {
                    label: Label::LaterToday,
                    when,
                })
            } else {
                let when = now.checked_add_signed(Duration::hours(3))?;
                Some(ParsedSnooze {
                    label: Label::InThreeHours,
                    when,
                })
            }
        }
        ["morning" | "morn"] => {
            let (when, is_today) = today_or_tomorrow(DEFAULT_TIME, now)?;
            let label = if is_today {
                Label::TodayAt(DEFAULT_TIME)
            } else {
                Label::Tomorrow
            };
            Some(ParsedSnooze { label, when })
        }
        ["noon" | "midday"] => {
            let (when, is_today) = today_or_tomorrow(NOON_TIME, now)?;
            let label = if is_today {
                Label::TodayAt(NOON_TIME)
            } else {
                Label::TomorrowAt(NOON_TIME)
            };
            Some(ParsedSnooze { label, when })
        }
        ["midnight"] => {
            let when = future_at(today.checked_add_days(Days::new(1))?, (0, 0), now)?;
            Some(ParsedSnooze {
                label: Label::TomorrowAt((0, 0)),
                when,
            })
        }
        ["afternoon" | "aft"] | ["this", "afternoon"] => {
            let (when, is_today) = today_or_tomorrow(AFTERNOON_TIME, now)?;
            let label = if is_today {
                Label::ThisAfternoon
            } else {
                Label::TomorrowAt(AFTERNOON_TIME)
            };
            Some(ParsedSnooze { label, when })
        }
        ["evening" | "eve" | "te"] | ["this", "evening"] => {
            let (when, is_today) = today_or_tomorrow(EVENING_TIME, now)?;
            let label = if is_today {
                Label::ThisEvening
            } else {
                Label::TomorrowEvening
            };
            Some(ParsedSnooze { label, when })
        }
        ["tonight" | "night"] => {
            let (when, is_today) = today_or_tomorrow(NIGHT_TIME, now)?;
            let label = if is_today {
                Label::Tonight
            } else {
                Label::TomorrowAt(NIGHT_TIME)
            };
            Some(ParsedSnooze { label, when })
        }
        ["eod"] | ["end", "of", "day"] => {
            let (when, _) = today_or_tomorrow(EOD_TIME, now)?;
            Some(ParsedSnooze {
                label: Label::EndOfDay,
                when,
            })
        }
        ["eow"] | ["end", "of", "week"] => {
            let when = if today.weekday() == Weekday::Fri {
                future_at(today, EOD_TIME, now)
                    .or_else(|| future_at(today.checked_add_days(Days::new(7))?, EOD_TIME, now))?
            } else {
                let fri = coming_weekday(today, Weekday::Fri)?;
                future_at(fri, EOD_TIME, now)?
            };
            Some(ParsedSnooze {
                label: Label::EndOfWeek,
                when,
            })
        }
        ["eom"] | ["end", "of", "month"] => {
            let this_end = end_of_month(today);
            let when = future_at(this_end, DEFAULT_TIME, now).or_else(|| {
                let next_first = today.with_day(1)?.checked_add_months(Months::new(1))?;
                future_at(end_of_month(next_first), DEFAULT_TIME, now)
            })?;
            Some(ParsedSnooze {
                label: Label::EndOfMonth,
                when,
            })
        }
        _ => None,
    }
}

fn end_of_month(date: NaiveDate) -> NaiveDate {
    let first = date.with_day(1).unwrap_or(date);
    first
        .checked_add_months(Months::new(1))
        .and_then(|next| next.pred_opt())
        .unwrap_or(date)
}

// ------------------------------------------------------------------ date / day expressions

/// Splits a trailing or leading time-of-day from a date+time phrase:
/// - `mon 4pm` / `mon at 4:30 pm` / `tomorrow evening` / `jan 5 2pm`
/// - `4pm mon` / `4:30 pm tomorrow` / `10am on fri`
fn split_time<'a>(tokens: &'a [&'a str]) -> Option<(&'a [&'a str], TimeOfDay)> {
    let n = tokens.len();
    if n < 2 {
        return None;
    }

    // Try peeling from the end (2 tokens like `4 pm` or `this evening`, then 1 token like `4pm`).
    for take in [2usize, 1] {
        if n <= take {
            continue;
        }
        let tail = &tokens[n - take..];
        let mut head = &tokens[..n - take];
        let had_at = head.last() == Some(&"at");
        if had_at {
            head = &head[..head.len() - 1];
        }
        if head.is_empty() {
            continue;
        }
        // Only allow bare single-digit hour at the end (`mon 4`, `t at 4`) when it isn't
        // preceded by a month name (`jan 4` was already handled as a pure date).
        if let Some(tod) = parse_tod_tokens(tail, true) {
            return Some((head, tod));
        }
    }

    // Try peeling from the start (`4pm mon`, `4 pm tomorrow`, `10am on fri`), a time with
    // a marker or a named period first; then a bare hour (`4 mon`), which only comes this far
    // once the whole was not a date (`5 jan` is the 5th of January, read before this).
    for allow_bare_hour in [false, true] {
        for take in [2usize, 1] {
            if n <= take {
                continue;
            }
            let head = &tokens[..take];
            let mut tail = &tokens[take..];
            if tail.first() == Some(&"on") {
                tail = &tail[1..];
            }
            if tail.is_empty() {
                continue;
            }
            if let Some(tod) = parse_tod_tokens(head, allow_bare_hour) {
                return Some((tail, tod));
            }
        }
    }

    None
}

fn parse_weekday(word: &str) -> Option<Weekday> {
    match word {
        "mon" | "monday" | "mo" => Some(Weekday::Mon),
        "tue" | "tues" | "tuesday" | "tu" => Some(Weekday::Tue),
        // Note: `we` is reserved for weekend (Saturday), never Wednesday.
        "wed" | "weds" | "wednesday" => Some(Weekday::Wed),
        "thu" | "thur" | "thurs" | "thursday" | "th" => Some(Weekday::Thu),
        "fri" | "friday" | "fr" => Some(Weekday::Fri),
        "sat" | "saturday" | "sa" => Some(Weekday::Sat),
        "sun" | "sunday" | "su" => Some(Weekday::Sun),
        _ => None,
    }
}

/// Strictly after `today`: 1..=7 days ahead.
fn coming_weekday(today: NaiveDate, target: Weekday) -> Option<NaiveDate> {
    let from = today.weekday().num_days_from_monday();
    let to = target.num_days_from_monday();
    let delta = (to + 7 - from) % 7;
    today.checked_add_days(Days::new(if delta == 0 { 7 } else { delta.into() }))
}

/// `target` inside the next Monday-Sunday calendar week after `today`.
fn next_week_weekday(today: NaiveDate, target: Weekday) -> Option<NaiveDate> {
    let to_next_monday = 7 - today.weekday().num_days_from_monday();
    today.checked_add_days(Days::new(
        (to_next_monday + target.num_days_from_monday()).into(),
    ))
}

fn parse_month(word: &str) -> Option<u32> {
    match word {
        "jan" | "january" => Some(1),
        "feb" | "february" => Some(2),
        "mar" | "march" => Some(3),
        "apr" | "april" => Some(4),
        "may" => Some(5),
        "jun" | "june" => Some(6),
        "jul" | "july" => Some(7),
        "aug" | "august" => Some(8),
        "sep" | "sept" | "september" => Some(9),
        "oct" | "october" => Some(10),
        "nov" | "november" => Some(11),
        "dec" | "december" => Some(12),
        _ => None,
    }
}

/// Parses a day number with optional English ordinal suffix (`5`, `5th`, `1st`, `2nd`, `3rd`).
fn parse_day_num(word: &str, require_ordinal: bool) -> Option<u32> {
    let (digits, has_suffix) = if let Some(d) = word
        .strip_suffix("st")
        .or_else(|| word.strip_suffix("nd"))
        .or_else(|| word.strip_suffix("rd"))
        .or_else(|| word.strip_suffix("th"))
    {
        (d, true)
    } else {
        (word, false)
    };
    if require_ordinal && !has_suffix {
        return None;
    }
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let day: u32 = digits.parse().ok()?;
    (1..=31).contains(&day).then_some(day)
}

fn parse_year_num(word: &str) -> Option<i32> {
    if word.len() == 4 && word.chars().all(|c| c.is_ascii_digit()) {
        let year: i32 = word.parse().ok()?;
        (2000..=2199).contains(&year).then_some(year)
    } else {
        None
    }
}

fn parse_date_with_time(
    tokens: &[&str],
    tod: Option<TimeOfDay>,
    now: DateTime<Local>,
    month_first: bool,
) -> Option<ParsedSnooze> {
    let tokens = match tokens.first() {
        Some(&"on") if tokens.len() >= 2 => &tokens[1..],
        _ => tokens,
    };
    let today = now.date_naive();
    let clock = tod.map_or(DEFAULT_TIME, |t| t.clock);

    match tokens {
        // Today
        ["tod" | "today"] => {
            if let Some(tod) = tod {
                let when = future_at(today, tod.clock, now)?;
                let label = match tod.kind {
                    TimeKind::Afternoon => Label::ThisAfternoon,
                    TimeKind::Evening => Label::ThisEvening,
                    TimeKind::Night => Label::Tonight,
                    _ => Label::TodayAt(tod.clock),
                };
                return Some(ParsedSnooze { label, when });
            }
            return parse_standalone_period(&["later"], now);
        }

        // Tomorrow: `t`, `tm`, `tmr`, `tmrw`, `tom`, `tomo`, `tomorrow`
        ["t" | "tm" | "tmr" | "tmrw" | "tom" | "tomo" | "tomorrow"] => {
            let date = today.checked_add_days(Days::new(1))?;
            let when = future_at(date, clock, now)?;
            let label = match tod {
                None => Label::Tomorrow,
                Some(TimeOfDay {
                    kind: TimeKind::Evening,
                    ..
                }) => Label::TomorrowEvening,
                Some(TimeOfDay {
                    kind: TimeKind::Morning,
                    ..
                }) => Label::Tomorrow,
                Some(t_of_day) => Label::TomorrowAt(t_of_day.clock),
            };
            return Some(ParsedSnooze { label, when });
        }

        // Day after tomorrow
        ["day", "after", "tomorrow"] | ["dat"] => {
            let date = today.checked_add_days(Days::new(2))?;
            let when = future_at(date, clock, now)?;
            return Some(ParsedSnooze {
                label: Label::InDays(2),
                when,
            });
        }

        // Weekend: `we`, `wknd`, `wkend`, `weekend`, `this weekend` -> Saturday
        ["we" | "wknd" | "wkend" | "weekend"] | ["this", "weekend"] => {
            let (date, is_this) = if today.weekday() == Weekday::Sat {
                if tod.is_some() && future_at(today, clock, now).is_some() {
                    (today, true)
                } else {
                    (today.checked_add_days(Days::new(7))?, false)
                }
            } else if today.weekday() == Weekday::Sun {
                (coming_weekday(today, Weekday::Sat)?, false)
            } else {
                (coming_weekday(today, Weekday::Sat)?, true)
            };
            let when = future_at(date, clock, now)?;
            let label = if is_this {
                Label::ThisWeekend
            } else {
                Label::NextWeekend
            };
            return Some(ParsedSnooze { label, when });
        }

        // Next weekend: `nwe`, `next weekend`
        ["nwe"] | ["next", "weekend"] => {
            let saturday = coming_weekday(today, Weekday::Sat)?;
            let date = if matches!(today.weekday(), Weekday::Sat | Weekday::Sun) {
                saturday
            } else {
                saturday.checked_add_days(Days::new(7))?
            };
            let when = future_at(date, clock, now)?;
            return Some(ParsedSnooze {
                label: Label::NextWeekend,
                when,
            });
        }

        // Next week: `nw`, `next week`, `next wk`, `next w`, `nextweek` -> next Monday
        ["nw" | "nextweek"] | ["next", "week" | "wk" | "w"] => {
            let date = coming_weekday(today, Weekday::Mon)?;
            let when = future_at(date, clock, now)?;
            return Some(ParsedSnooze {
                label: Label::NextWeek,
                when,
            });
        }

        // Next month: `nm`, `next month`, `next mo`, `nextmonth` -> 1st of next month
        ["nm" | "nextmonth"] | ["next", "month" | "mo"] => {
            let date = today.with_day(1)?.checked_add_months(Months::new(1))?;
            let when = future_at(date, clock, now)?;
            return Some(ParsedSnooze {
                label: Label::NextMonth,
                when,
            });
        }

        // Next year: `ny`, `next year`, `next yr`, `nextyear` -> Jan 1 of next year
        ["ny" | "nextyear"] | ["next", "year" | "yr"] => {
            let date = NaiveDate::from_ymd_opt(today.year() + 1, 1, 1)?;
            let when = future_at(date, clock, now)?;
            return Some(ParsedSnooze {
                label: Label::NextYear,
                when,
            });
        }

        // Next <weekday>: `next mon`, `next fri`
        ["next", day] => {
            let target = parse_weekday(day)?;
            let date = next_week_weekday(today, target)?;
            let when = future_at(date, clock, now)?;
            return Some(ParsedSnooze {
                label: Label::NextWeekday(date),
                when,
            });
        }

        // Bare or `this` <weekday>: `mon`, `fri`, `this fri`
        [day] | ["this", day] => {
            if let Some(target) = parse_weekday(day) {
                let date = if today.weekday() == target
                    && tod.is_some()
                    && future_at(today, clock, now).is_some()
                {
                    today
                } else {
                    coming_weekday(today, target)?
                };
                let when = future_at(date, clock, now)?;
                let next_mon = coming_weekday(today, Weekday::Mon)?;
                let label = if date == today {
                    Label::TodayAt(clock)
                } else if date >= next_mon {
                    Label::NextWeekday(date)
                } else {
                    Label::Weekday(date)
                };
                return Some(ParsedSnooze { label, when });
            }
        }
        _ => {}
    }

    // Specific calendar dates (`jan 5`, `5 jan`, `dec 25 2027`, `12/25`, `2027-01-15`, `15th`).
    let date = parse_calendar_date(tokens, clock, now, month_first)?;
    let when = future_at(date, clock, now)?;
    let label = Label::Date {
        date,
        with_year: date.year() != today.year(),
    };
    Some(ParsedSnooze { label, when })
}

fn parse_calendar_date(
    tokens: &[&str],
    clock: (u32, u32),
    now: DateTime<Local>,
    month_first: bool,
) -> Option<NaiveDate> {
    match tokens {
        // Single token: ISO `YYYY-MM-DD`, slash `M/D` / `M/D/YYYY`, or ordinal `15th`.
        [one] => {
            // ISO YYYY-MM-DD
            if let Some(date) = parse_iso_date(one) {
                return future_at(date, clock, now).map(|_| date);
            }
            // Slash M/D or M/D/YYYY
            if let Some(date) = parse_slash_date_as(one, month_first, clock, now) {
                return Some(date);
            }
            // Ordinal day of month (`1st`, `15th`, `31st`)
            if let Some(day) = parse_day_num(one, true) {
                return next_day_of_month(day, clock, now);
            }
            None
        }
        // `jan 5`, `january 5th`, `5 jan`, `5th jan`
        [a, b] => {
            if let (Some(month), Some(day)) = (parse_month(a), parse_day_num(b, false)) {
                return next_month_day(month, day, clock, now);
            }
            if let (Some(day), Some(month)) = (parse_day_num(a, false), parse_month(b)) {
                return next_month_day(month, day, clock, now);
            }
            None
        }
        // `jan 5 2027`, `5 jan 2027`
        [a, b, c] => {
            let year = parse_year_num(c)?;
            let (month, day) = if let (Some(m), Some(d)) = (parse_month(a), parse_day_num(b, false))
            {
                (m, d)
            } else if let (Some(d), Some(m)) = (parse_day_num(a, false), parse_month(b)) {
                (m, d)
            } else {
                return None;
            };
            let date = NaiveDate::from_ymd_opt(year, month, day)?;
            future_at(date, clock, now).map(|_| date)
        }
        _ => None,
    }
}

fn parse_iso_date(s: &str) -> Option<NaiveDate> {
    let mut parts = s.split('-');
    let y: i32 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(2000..=2199).contains(&y) {
        return None;
    }
    NaiveDate::from_ymd_opt(y, m, d)
}

/// `M/D` (or `D/M` without `month_first`), with a year after it or not. A number over 12
/// can only be the day, whichever way round.
fn parse_slash_date_as(
    s: &str,
    month_first: bool,
    clock: (u32, u32),
    now: DateTime<Local>,
) -> Option<NaiveDate> {
    let parts: Vec<&str> = s.split('/').collect();
    if !(2..=3).contains(&parts.len()) {
        return None;
    }
    let a: u32 = parts[0].parse().ok()?;
    let b: u32 = parts[1].parse().ok()?;
    // A number over 12 can only be the day; else the language's order.
    let day_first = if a > 12 || b > 12 {
        a > 12
    } else {
        !month_first
    };
    let (month, day) = if day_first { (b, a) } else { (a, b) };
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if let Some(year_str) = parts.get(2) {
        let raw: i32 = year_str.parse().ok()?;
        let year = if year_str.len() == 2 { 2000 + raw } else { raw };
        if !(2000..=2199).contains(&year) {
            return None;
        }
        let date = NaiveDate::from_ymd_opt(year, month, day)?;
        future_at(date, clock, now).map(|_| date)
    } else {
        next_month_day(month, day, clock, now)
    }
}

/// Earliest future occurrence of `(month, day)` at `clock` (checking up to 4 years ahead
/// so Feb 29 lands on the next leap year).
fn next_month_day(
    month: u32,
    day: u32,
    clock: (u32, u32),
    now: DateTime<Local>,
) -> Option<NaiveDate> {
    let year = now.date_naive().year();
    for offset in 0..=4 {
        if let Some(date) = NaiveDate::from_ymd_opt(year + offset, month, day)
            && future_at(date, clock, now).is_some()
        {
            return Some(date);
        }
    }
    None
}

/// Earliest future date whose day-of-month is `day` (skipping shorter months like Feb for `31st`).
fn next_day_of_month(day: u32, clock: (u32, u32), now: DateTime<Local>) -> Option<NaiveDate> {
    let first = now.date_naive().with_day(1)?;
    for offset in 0..=12 {
        let month_start = first.checked_add_months(Months::new(offset))?;
        if let Some(date) = month_start.with_day(day)
            && future_at(date, clock, now).is_some()
        {
            return Some(date);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `super::parse` with English's order of a slash date (month first).
    fn parse(input: &str, now: DateTime<Local>) -> Option<ParsedSnooze> {
        super::parse(input, now, true)
    }

    fn day(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).unwrap()
    }

    fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime<Local> {
        local_at(NaiveDate::from_ymd_opt(y, mo, d).unwrap(), (h, mi)).unwrap()
    }

    /// Tuesday, Dec 22, 2026 at 14:54:00 local time.
    fn now_tue_1454() -> DateTime<Local> {
        at(2026, 12, 22, 14, 54)
    }

    fn ymdhm(dt: DateTime<Local>) -> (i32, u32, u32, u32, u32) {
        (dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute())
    }

    /// What `input` resolves to at `now`.
    fn when(input: &str, now: DateTime<Local>) -> (i32, u32, u32, u32, u32) {
        ymdhm(parse(input, now).unwrap_or_else(|| panic!("{input}")).when)
    }

    #[test]
    fn user_requested_examples_parse_as_expected() {
        let now = now_tue_1454();

        // mon = next monday (Dec 28, 9:00)
        let mon = parse("mon", now).expect("mon");
        assert_eq!(ymdhm(mon.when), (2026, 12, 28, 9, 0));
        assert_eq!(mon.label, Label::NextWeekday(day(2026, 12, 28)));

        // t = tomorrow (Dec 23, 9:00)
        let t = parse("t", now).expect("t");
        assert_eq!(ymdhm(t.when), (2026, 12, 23, 9, 0));
        assert_eq!(t.label, Label::Tomorrow);

        // 4pm before 4pm = today 4pm
        let four_pm = parse("4pm", now).expect("4pm");
        assert_eq!(ymdhm(four_pm.when), (2026, 12, 22, 16, 0));
        assert_eq!(four_pm.label, Label::TodayAt((16, 0)));

        // 4pm after 4pm = tomorrow 4pm
        let next_four = parse("4pm", at(2026, 12, 22, 16, 15)).expect("4pm after 4pm");
        assert_eq!(ymdhm(next_four.when), (2026, 12, 23, 16, 0));
        assert_eq!(next_four.label, Label::TomorrowAt((16, 0)));

        // 4pm at exact 4:00pm = tomorrow 4pm
        assert_eq!(when("4pm", at(2026, 12, 22, 16, 0)), (2026, 12, 23, 16, 0));

        // nw, next week = next week (monday)
        for input in ["nw", "next week", "NEXT WEEK", "next wk"] {
            let p = parse(input, now).unwrap_or_else(|| panic!("{input}"));
            assert_eq!(ymdhm(p.when), (2026, 12, 28, 9, 0), "{input}");
            assert_eq!(p.label, Label::NextWeek, "{input}");
        }

        // 7d = 7 days from now
        let seven_d = parse("7d", now).expect("7d");
        assert_eq!(ymdhm(seven_d.when), (2026, 12, 29, 9, 0));
        assert_eq!(seven_d.label, Label::InDays(7));

        // 1h = 1 hour from now
        let one_h = parse("1h", now).expect("1h");
        assert_eq!(ymdhm(one_h.when), (2026, 12, 22, 15, 54));
        assert_eq!(one_h.label, Label::InHours(1));

        // Months need `mo` or more.
        for input in ["10mo", "10 months", "10 mo", "in 10 months", "10mos"] {
            let p = parse(input, now).unwrap_or_else(|| panic!("{input}"));
            assert_eq!(ymdhm(p.when), (2027, 10, 22, 9, 0), "{input}");
            assert_eq!(p.label, Label::InMonths(10), "{input}");
        }

        // `m` is minutes, glued or not.
        for input in [
            "10m",
            "10 m",
            "in 10m",
            "10min",
            "10 min",
            "10mins",
            "10 minutes",
            "in 10min",
        ] {
            let p = parse(input, now).unwrap_or_else(|| panic!("{input}"));
            assert_eq!(ymdhm(p.when), (2026, 12, 22, 15, 4), "{input}");
            assert_eq!(p.label, Label::InMinutes(10), "{input}");
        }

        // we, weekend = saturday
        for input in ["we", "weekend", "this weekend", "wknd"] {
            let p = parse(input, now).unwrap_or_else(|| panic!("{input}"));
            assert_eq!(ymdhm(p.when), (2026, 12, 26, 9, 0), "{input}");
            assert_eq!(p.label, Label::ThisWeekend, "{input}");
        }
    }

    #[test]
    fn mon_is_monday_never_months() {
        let now = now_tue_1454();
        // Monday the 28th at 4 (as a bare hour reads, `parse_time`), not four months on.
        let four_mon = when("4 mon", now);
        let (y, m, d, h, min) = four_mon;
        assert_eq!((y, m, d, h % 12, min), (2026, 12, 28, 4, 0));
        assert_eq!(when("mon 4", now), four_mon);
        assert_eq!(when("4pm mon", now), (2026, 12, 28, 16, 0));
        // A day and its month still read as a date, not an hour.
        assert_eq!(when("5 jan", now), (2027, 1, 5, 9, 0));
    }

    #[test]
    fn weekdays_and_next_weekdays_resolve_accurately() {
        let now = now_tue_1454(); // Tue Dec 22, 2026

        // Later this week: coming occurrence
        assert_eq!(when("wed", now), (2026, 12, 23, 9, 0));
        assert_eq!(when("thu", now), (2026, 12, 24, 9, 0));
        let fri = parse("fri", now).unwrap();
        assert_eq!(ymdhm(fri.when), (2026, 12, 25, 9, 0));
        assert_eq!(fri.label, Label::Weekday(day(2026, 12, 25)));

        // Same weekday without time -> next week
        let tue = parse("tue", now).unwrap();
        assert_eq!(ymdhm(tue.when), (2026, 12, 29, 9, 0));
        assert_eq!(tue.label, Label::NextWeekday(day(2026, 12, 29)));

        // Same weekday with future time -> today
        assert_eq!(when("tue 4pm", now), (2026, 12, 22, 16, 0));

        // Explicit `next <weekday>` -> next calendar week
        let next_fri = parse("next fri", now).unwrap();
        assert_eq!(ymdhm(next_fri.when), (2027, 1, 1, 9, 0));
        assert_eq!(next_fri.label, Label::NextWeekday(day(2027, 1, 1)));

        // `mon` on a Monday -> next Monday (7 days)
        assert_eq!(when("mon", at(2026, 12, 21, 10, 0)), (2026, 12, 28, 9, 0));
    }

    #[test]
    fn end_of_week_weekend_and_next_week_from_each_day() {
        // Fri 25 Dec 2026, before and after 17:00.
        assert_eq!(when("eow", at(2026, 12, 25, 10, 0)), (2026, 12, 25, 17, 0));
        assert_eq!(when("eow", at(2026, 12, 25, 18, 0)), (2027, 1, 1, 17, 0));
        // Saturday and Sunday: the coming Friday.
        assert_eq!(when("eow", at(2026, 12, 26, 10, 0)), (2027, 1, 1, 17, 0));
        assert_eq!(when("eow", at(2026, 12, 27, 10, 0)), (2027, 1, 1, 17, 0));

        // The weekend from a Friday is the next day; from a Saturday, the one after (a
        // time still ahead today stays today); from a Sunday, the coming Saturday.
        assert_eq!(when("we", at(2026, 12, 25, 10, 0)), (2026, 12, 26, 9, 0));
        assert_eq!(when("we", at(2026, 12, 26, 10, 0)), (2027, 1, 2, 9, 0));
        assert_eq!(
            when("we 4pm", at(2026, 12, 26, 10, 0)),
            (2026, 12, 26, 16, 0)
        );
        assert_eq!(when("we", at(2026, 12, 27, 10, 0)), (2027, 1, 2, 9, 0));

        // Next week is always the coming Monday, from a Sunday the next day.
        assert_eq!(when("nw", at(2026, 12, 25, 10, 0)), (2026, 12, 28, 9, 0));
        assert_eq!(when("nw", at(2026, 12, 27, 23, 0)), (2026, 12, 28, 9, 0));
        assert_eq!(when("nw", at(2026, 12, 28, 8, 0)), (2027, 1, 4, 9, 0));
    }

    #[test]
    fn later_is_this_evening_before_five_and_three_hours_after() {
        let before = parse("later", at(2026, 12, 22, 16, 59)).unwrap();
        assert_eq!(ymdhm(before.when), (2026, 12, 22, 18, 0));
        assert_eq!(before.label, Label::LaterToday);
        let after = parse("later", at(2026, 12, 22, 17, 0)).unwrap();
        assert_eq!(ymdhm(after.when), (2026, 12, 22, 20, 0));
        assert_eq!(after.label, Label::InThreeHours);
    }

    #[test]
    fn a_month_on_from_a_months_end_is_the_next_months_last_day() {
        assert_eq!(when("1mo", at(2027, 1, 31, 10, 0)), (2027, 2, 28, 9, 0));
        assert_eq!(when("1mo", at(2028, 1, 31, 10, 0)), (2028, 2, 29, 9, 0));
        assert_eq!(when("1mo", at(2026, 8, 31, 10, 0)), (2026, 9, 30, 9, 0));
        assert_eq!(when("eom", at(2026, 8, 31, 10, 0)), (2026, 9, 30, 9, 0));
        assert_eq!(when("eom", at(2027, 2, 3, 10, 0)), (2027, 2, 28, 9, 0));
        assert_eq!(when("nm", at(2026, 8, 31, 10, 0)), (2026, 9, 1, 9, 0));
    }

    #[test]
    fn compound_and_word_durations_work() {
        let now = now_tue_1454();

        // Compound hours + minutes (`m` after `h` means minutes!)
        for input in [
            "1h30m",
            "1h30min",
            "1h 30m",
            "1 hour and 30 minutes",
            "1.5h",
        ] {
            let p = parse(input, now).unwrap_or_else(|| panic!("{input}"));
            assert_eq!(ymdhm(p.when), (2026, 12, 22, 16, 24), "{input}");
            assert_eq!(
                p.label,
                Label::InHoursMinutes {
                    hours: 1,
                    minutes: 30
                },
                "{input}"
            );
        }

        // Half an hour
        let half = parse("half an hour", now).unwrap();
        assert_eq!(ymdhm(half.when), (2026, 12, 22, 15, 24));
        assert_eq!(half.label, Label::InMinutes(30));

        // Word numbers
        assert_eq!(when("in a week", now), (2026, 12, 29, 9, 0));
        assert_eq!(when("in an hour", now), (2026, 12, 22, 15, 54));
        assert_eq!(when("two days", now), (2026, 12, 24, 9, 0));

        // Duration + time of day
        let d_time = parse("7d 4pm", now).unwrap();
        assert_eq!(ymdhm(d_time.when), (2026, 12, 29, 16, 0));
        assert_eq!(d_time.label, Label::InDays(7));

        let w_time = parse("in 2 weeks at 2:30pm", now).unwrap();
        assert_eq!(ymdhm(w_time.when), (2027, 1, 5, 14, 30));
        assert_eq!(w_time.label, Label::InWeeks(2));

        // Years
        let yr = parse("1y", now).unwrap();
        assert_eq!(ymdhm(yr.when), (2027, 12, 22, 9, 0));
        assert_eq!(yr.label, Label::InYears(1));
    }

    #[test]
    fn combinations_periods_and_calendar_dates_work() {
        let now = now_tue_1454();

        // Day + time in either order
        assert_eq!(when("mon 4pm", now), (2026, 12, 28, 16, 0));
        assert_eq!(when("mon at 4:30 pm", now), (2026, 12, 28, 16, 30));
        assert_eq!(when("4pm mon", now), (2026, 12, 28, 16, 0));
        assert_eq!(when("t 4pm", now), (2026, 12, 23, 16, 0));
        assert_eq!(when("t evening", now), (2026, 12, 23, 18, 0));
        assert_eq!(when("nw 10am", now), (2026, 12, 28, 10, 0));
        assert_eq!(when("we 11am", now), (2026, 12, 26, 11, 0));

        // Periods
        assert_eq!(when("tonight", now), (2026, 12, 22, 20, 0));
        assert_eq!(when("evening", now), (2026, 12, 22, 18, 0));
        assert_eq!(when("eod", now), (2026, 12, 22, 17, 0));
        assert_eq!(when("eow", now), (2026, 12, 25, 17, 0));
        assert_eq!(when("eom", now), (2026, 12, 31, 9, 0));
        assert_eq!(when("nm", now), (2027, 1, 1, 9, 0));
        assert_eq!(when("ny", now), (2027, 1, 1, 9, 0));

        // Calendar dates
        assert_eq!(when("dec 25", now), (2026, 12, 25, 9, 0));
        assert_eq!(when("25 dec", now), (2026, 12, 25, 9, 0));
        assert_eq!(when("jan 5", now), (2027, 1, 5, 9, 0));
        assert_eq!(when("jan 5 4pm", now), (2027, 1, 5, 16, 0));
        assert_eq!(when("12/25", now), (2026, 12, 25, 9, 0));
        assert_eq!(when("2027-02-14", now), (2027, 2, 14, 9, 0));
        assert_eq!(when("25th", now), (2026, 12, 25, 9, 0));
        assert_eq!(when("15th", now), (2027, 1, 15, 9, 0));
    }

    #[test]
    fn slash_dates_put_the_month_first_where_the_language_does() {
        let now = now_tue_1454();
        let date = |s: &str, month_first: bool| {
            parse_slash_date_as(s, month_first, DEFAULT_TIME, now).map(|d| (d.month(), d.day()))
        };
        assert_eq!(date("1/2", true), Some((1, 2)));
        assert_eq!(date("1/2", false), Some((2, 1)));
        // A number over 12 is the day, whichever way round.
        assert_eq!(date("25/12", true), Some((12, 25)));
        assert_eq!(date("12/25", false), Some((12, 25)));
    }

    #[test]
    fn invalid_or_past_inputs_return_none() {
        let now = now_tue_1454();
        for bad in [
            "",
            "   ",
            "asdf",
            "0d",
            "0min",
            "0m",
            "2020-01-01",
            "today 1pm",
            "2026",
            "99:99",
            "10min 4pm",
            "feb 30",
        ] {
            assert!(parse(bad, now).is_none(), "expected None for {bad:?}");
        }
    }

    #[test]
    fn huge_or_pasted_input_is_not_a_time_and_never_panics() {
        let now = now_tue_1454();
        // Each part alone is in range; together they would run off the calendar.
        let many = "36500d ".repeat(3000);
        assert!(parse(&many, now).is_none());
        let glued = "36500d".repeat(3000);
        assert!(parse(&glued, now).is_none());
        // Within the length, but more parts than a duration has.
        assert!(parse("1d 1d 1d 1d 1d 1d 1d", now).is_none());
        assert!(parse("1d1d1d1d1d1d1d", now).is_none());
        // Over the length, even when its start is a time.
        let long = format!("7d {}", "x".repeat(MAX_INPUT));
        assert!(parse(&long, now).is_none());
        let pasted = "9".repeat(10_000);
        assert!(parse(&pasted, now).is_none());
        // The largest of each still resolves, without overflow.
        assert!(parse("100y", now).is_some());
        assert!(parse("36500d 5200w", now).is_some());
        assert!(parse("87600h 525600min", now).is_some());
        // Six parts is still a duration.
        assert_eq!(when("1d 1d 1d 1d 1d 1d", now), (2026, 12, 28, 9, 0));
    }

    #[test]
    fn a_date_says_its_year_only_when_it_is_another_years() {
        let now = now_tue_1454();
        assert_eq!(
            parse("dec 25", now).unwrap().label,
            Label::Date {
                date: day(2026, 12, 25),
                with_year: false
            }
        );
        assert_eq!(
            parse("jan 5", now).unwrap().label,
            Label::Date {
                date: day(2027, 1, 5),
                with_year: true
            }
        );
        // A slash date reads day first where the language puts the day first.
        let (us, eu) = (
            super::parse("1/2", now, true).unwrap(),
            super::parse("1/2", now, false).unwrap(),
        );
        assert_eq!((us.when.month(), us.when.day()), (1, 2));
        assert_eq!((eu.when.month(), eu.when.day()), (2, 1));
    }

    #[test]
    fn examples_outside_english_are_only_forms_every_language_reads() {
        let now = now_tue_1454();
        let (short, full) = (
            examples_in(false, true, now),
            examples_in(false, false, now),
        );
        for list in [&short, &full] {
            for form in list.split(", ") {
                assert!(parse(form, now).is_some(), "{form}");
                // No words and no slash dates: digits with a unit, a 24-hour time, ISO.
                assert!(!form.contains('/'), "{form}");
                assert!(
                    form.starts_with(|c: char| c.is_ascii_digit()),
                    "{form} starts with a word"
                );
                assert!(!form.ends_with('m') || form.ends_with("min"), "{form}");
            }
        }
        assert!(full.contains("2027-01-15"), "{full}");
        for form in examples_in(true, false, now).split(", ") {
            assert!(parse(form, now).is_some(), "{form}");
        }
    }

    /// A zone an hour ahead of UTC, two in summer: the clocks go forward at 2:00 on
    /// 28 March 2027 (2:00 to 2:59 never happen) and back at 3:00 on 31 October 2027 (2:00
    /// to 2:59 happen twice), as in central Europe.
    #[derive(Clone, Copy, Debug)]
    struct Summer;

    impl Summer {
        fn local(y: i32, m: u32, d: u32, h: u32) -> chrono::NaiveDateTime {
            NaiveDate::from_ymd_opt(y, m, d)
                .unwrap()
                .and_hms_opt(h, 0, 0)
                .unwrap()
        }
        fn winter() -> chrono::FixedOffset {
            chrono::FixedOffset::east_opt(3600).unwrap()
        }
        fn summer() -> chrono::FixedOffset {
            chrono::FixedOffset::east_opt(7200).unwrap()
        }
    }

    impl TimeZone for Summer {
        type Offset = chrono::FixedOffset;

        fn from_offset(_: &chrono::FixedOffset) -> Self {
            Summer
        }

        fn offset_from_local_date(&self, local: &NaiveDate) -> LocalResult<chrono::FixedOffset> {
            self.offset_from_local_datetime(&local.and_hms_opt(12, 0, 0).unwrap())
        }

        fn offset_from_local_datetime(
            &self,
            local: &chrono::NaiveDateTime,
        ) -> LocalResult<chrono::FixedOffset> {
            let (forward, back) = (Self::local(2027, 3, 28, 2), Self::local(2027, 10, 31, 2));
            let hour = Duration::hours(1);
            if *local < forward || *local >= back + hour {
                LocalResult::Single(Self::winter())
            } else if *local < forward + hour {
                LocalResult::None
            } else if *local < back {
                LocalResult::Single(Self::summer())
            } else {
                LocalResult::Ambiguous(Self::summer(), Self::winter())
            }
        }

        fn offset_from_utc_date(&self, utc: &NaiveDate) -> chrono::FixedOffset {
            self.offset_from_utc_datetime(&utc.and_hms_opt(12, 0, 0).unwrap())
        }

        fn offset_from_utc_datetime(&self, utc: &chrono::NaiveDateTime) -> chrono::FixedOffset {
            // 2:00 winter time and 3:00 summer time are both 1:00 UTC.
            if *utc >= Self::local(2027, 3, 28, 1) && *utc < Self::local(2027, 10, 31, 1) {
                Self::summer()
            } else {
                Self::winter()
            }
        }
    }

    #[test]
    fn a_time_the_clocks_skip_is_the_first_one_after_them() {
        let day = NaiveDate::from_ymd_opt(2027, 3, 28).unwrap();
        let when = resolve(&Summer, day, (2, 30)).expect("not None in the gap");
        assert_eq!((when.hour(), when.minute()), (3, 0));
        assert_eq!(when.naive_utc(), Summer::local(2027, 3, 28, 1));
        // Either side of the gap is as typed.
        let before = resolve(&Summer, day, (1, 59)).unwrap();
        assert_eq!((before.hour(), before.minute()), (1, 59));
        let after = resolve(&Summer, day, (3, 0)).unwrap();
        assert_eq!(after, when);
    }

    #[test]
    fn a_time_that_happens_twice_is_the_first_of_the_two() {
        let day = NaiveDate::from_ymd_opt(2027, 10, 31).unwrap();
        let when = resolve(&Summer, day, (2, 30)).expect("a time");
        assert_eq!((when.hour(), when.minute()), (2, 30));
        // Still summer time: 0:30 UTC, not 1:30.
        assert_eq!(when.offset().local_minus_utc(), 7200);
        assert_eq!(
            when.naive_utc(),
            Summer::local(2027, 10, 31, 0) + Duration::minutes(30)
        );
    }
}
