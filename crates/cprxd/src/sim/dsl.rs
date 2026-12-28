// SPDX-License-Identifier: GPL-3.0-or-later
//! Line-oriented DSL parser for `--sim-script` and interactive stdin triggers.

use crate::ipc::{CallStatus, CarPlayManeuverType, CarPlayRouteState, SpeechMode};
use crate::session::map_iap2_maneuver;
use cprx_iap2::control::LocationMask;

pub(super) const DEFAULT_DEVICE_NAME: &str = "Simulated Phone";
pub(super) const DEFAULT_BT_MAC: &str = "02:00:00:00:00:01";
const DEFAULT_WAIT_CLIENT_TIMEOUT_MS: u64 = 30_000;

/// Parsed line-oriented simulator scenario / interactive trigger action.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum SimAction {
    WaitClient {
        timeout_ms: u64,
    },
    Sleep {
        ms: u64,
    },
    Attach {
        device_name: String,
        bt_mac: String,
    },
    Disconnect,
    Pairing {
        active: bool,
    },
    Call {
        status: CallStatus,
        caller: Option<String>,
    },
    AltAudio {
        active: bool,
    },
    RouteGuidance {
        state: CarPlayRouteState,
        maneuver: CarPlayManeuverType,
        raw_code: Option<u16>,
        distance_m: Option<u32>,
        road_name: Option<String>,
        current_road_name: Option<String>,
        destination_name: Option<String>,
        speed_limit_kph: Option<u16>,
        eta_seconds: Option<u32>,
    },
    OemExit,
    RadioPriority {
        wifi_priority: bool,
    },
    Location {
        active: bool,
        mask: LocationMask,
    },
    Speech {
        mode: Option<SpeechMode>,
    },
    Time {
        utc_ms: Option<i64>,
        utc_offset_min: Option<i16>,
        dst_offset_min: Option<i16>,
    },
    Quit,
}

/// Tokenizes one DSL line with single/double quote support and `#` comments outside quotes.
pub(crate) fn split_dsl_tokens(line: &str) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();

    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if q == '"' && c == '\\' {
                    cur.push(chars.next().ok_or("trailing backslash inside quote")?);
                } else {
                    cur.push(c);
                }
            }
            None if c == '#' && !in_token => break,
            None if c.is_whitespace() => {
                if in_token {
                    out.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                in_token = true;
            }
            None => {
                cur.push(c);
                in_token = true;
            }
        }
    }
    if quote.is_some() {
        return Err("unterminated quote");
    }
    if in_token {
        out.push(cur);
    }
    Ok(out)
}

fn parse_on_off(tok: &str) -> Result<bool, &'static str> {
    match tok {
        "on" | "true" | "1" => Ok(true),
        "off" | "false" | "0" => Ok(false),
        _ => Err("expected on|off"),
    }
}

fn parse_maneuver_arg(tok: &str) -> Result<(CarPlayManeuverType, Option<u16>), &'static str> {
    if let Ok(code) = tok.parse::<u16>() {
        if code > 53 {
            return Err("maneuver code out of 0..=53");
        }
        return Ok((map_iap2_maneuver(code, None, None), Some(code)));
    }
    if let Some(rest) = tok.strip_prefix("roundabout_exit:") {
        let n = rest
            .parse::<u8>()
            .ok()
            .filter(|&v| (1..=19).contains(&v))
            .ok_or("invalid roundabout exit")?;
        return Ok((CarPlayManeuverType::RoundaboutExit { exit_number: n }, None));
    }
    let mv = match tok {
        "no_turn" => CarPlayManeuverType::NoTurn,
        "straight" => CarPlayManeuverType::Straight,
        "slight_left" => CarPlayManeuverType::SlightLeft,
        "left" => CarPlayManeuverType::Left,
        "sharp_left" => CarPlayManeuverType::SharpLeft,
        "slight_right" => CarPlayManeuverType::SlightRight,
        "right" => CarPlayManeuverType::Right,
        "sharp_right" => CarPlayManeuverType::SharpRight,
        "u_turn_left" => CarPlayManeuverType::UTurnLeft,
        "u_turn_right" => CarPlayManeuverType::UTurnRight,
        "roundabout_exit" => CarPlayManeuverType::RoundaboutExit { exit_number: 1 },
        "merge_left" => CarPlayManeuverType::MergeLeft,
        "merge_right" => CarPlayManeuverType::MergeRight,
        "keep_left" => CarPlayManeuverType::KeepLeft,
        "keep_right" => CarPlayManeuverType::KeepRight,
        "off_ramp_left" => CarPlayManeuverType::OffRampLeft,
        "off_ramp_right" => CarPlayManeuverType::OffRampRight,
        "arrive" => CarPlayManeuverType::Arrive,
        "arrive_left" => CarPlayManeuverType::ArriveLeft,
        "arrive_right" => CarPlayManeuverType::ArriveRight,
        "off_route" => CarPlayManeuverType::OffRoute,
        _ => return Err("unknown maneuver"),
    };
    Ok((mv, None))
}

fn is_route_guidance_flag(tok: &str) -> bool {
    matches!(tok, "--current-road" | "--dest" | "--speed-limit" | "--eta")
}

fn validate_sim_text(val: &str, err: &'static str) -> Result<String, &'static str> {
    if val.is_empty() || val.chars().any(char::is_control) {
        return Err(err);
    }
    Ok(val.to_string())
}

#[derive(Default)]
struct RouteGuidanceFlags {
    current_road_name: Option<String>,
    destination_name: Option<String>,
    speed_limit_kph: Option<u16>,
    eta_seconds: Option<u32>,
}

fn parse_route_guidance_flags(args: &[String]) -> Result<RouteGuidanceFlags, &'static str> {
    let mut out = RouteGuidanceFlags::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--current-road" => {
                if out.current_road_name.is_some() {
                    return Err("duplicate --current-road");
                }
                let val = args
                    .get(i + 1)
                    .filter(|v| !is_route_guidance_flag(v))
                    .ok_or("missing value for --current-road")?;
                out.current_road_name = Some(validate_sim_text(val, "invalid --current-road")?);
            }
            "--dest" => {
                if out.destination_name.is_some() {
                    return Err("duplicate --dest");
                }
                let val = args
                    .get(i + 1)
                    .filter(|v| !is_route_guidance_flag(v))
                    .ok_or("missing value for --dest")?;
                out.destination_name = Some(validate_sim_text(val, "invalid --dest")?);
            }
            "--speed-limit" => {
                if out.speed_limit_kph.is_some() {
                    return Err("duplicate --speed-limit");
                }
                let val = args.get(i + 1).ok_or("missing value for --speed-limit")?;
                out.speed_limit_kph = Some(val.parse().map_err(|_| "invalid --speed-limit")?);
            }
            "--eta" => {
                if out.eta_seconds.is_some() {
                    return Err("duplicate --eta");
                }
                let val = args.get(i + 1).ok_or("missing value for --eta")?;
                out.eta_seconds = Some(val.parse().map_err(|_| "invalid --eta")?);
            }
            _ => return Err("unknown route-guidance option"),
        }
        i += 2;
    }
    Ok(out)
}

fn parse_route_guidance_args(args: &[String]) -> Result<SimAction, &'static str> {
    let first = args
        .first()
        .ok_or("route-guidance requires <state>")?
        .as_str();
    let state = match first {
        "active" => CarPlayRouteState::Active,
        "inactive" | "not_set" => CarPlayRouteState::NotSet,
        "rerouting" => CarPlayRouteState::Rerouting,
        "arrived" => CarPlayRouteState::Arrived,
        "paused" => CarPlayRouteState::Paused,
        "cancelled" => CarPlayRouteState::Cancelled,
        _ => return Err("unknown route-guidance state"),
    };

    let mut i = 1usize;
    let mut pos: Vec<&str> = Vec::with_capacity(3);
    while i < args.len() && pos.len() < 3 && !args[i].starts_with("--") {
        pos.push(args[i].as_str());
        i += 1;
    }

    let (maneuver, raw_code) = match pos.first() {
        Some(tok) => parse_maneuver_arg(tok)?,
        None if state == CarPlayRouteState::Active => (CarPlayManeuverType::Straight, None),
        None => (CarPlayManeuverType::NoTurn, None),
    };
    let distance_m = match pos.get(1) {
        Some(tok) => Some(tok.parse().map_err(|_| "invalid distance_m")?),
        None => None,
    };
    let road_name = match pos.get(2) {
        Some(tok) => Some(validate_sim_text(tok, "invalid road_name")?),
        None => None,
    };
    let flags = parse_route_guidance_flags(&args[i..])?;

    Ok(SimAction::RouteGuidance {
        state,
        maneuver,
        raw_code,
        distance_m,
        road_name,
        current_road_name: flags.current_road_name,
        destination_name: flags.destination_name,
        speed_limit_kph: flags.speed_limit_kph,
        eta_seconds: flags.eta_seconds,
    })
}

fn parse_location_args(args: &[String]) -> Result<SimAction, &'static str> {
    let first = args.first().ok_or("location requires on|off")?;
    let active = parse_on_off(first)?;
    if !active {
        if args.len() != 1 {
            return Err("location off takes no extra arguments");
        }
        return Ok(SimAction::Location {
            active: false,
            mask: LocationMask::default(),
        });
    }
    if args.len() == 1 {
        return Ok(SimAction::Location {
            active: true,
            mask: LocationMask {
                gpgga: true,
                gprmc: true,
                gphdt: true,
            },
        });
    }
    let mut mask = LocationMask::default();
    for tok in &args[1..] {
        match tok.to_ascii_lowercase().as_str() {
            "gga" | "gpgga" => mask.gpgga = true,
            "rmc" | "gprmc" => mask.gprmc = true,
            "hdt" | "gphdt" => mask.gphdt = true,
            _ => return Err("unknown location mask token (expected gga|rmc|hdt)"),
        }
    }
    Ok(SimAction::Location { active: true, mask })
}

fn parse_attach_args(args: &[String]) -> Result<SimAction, &'static str> {
    let device_name = args
        .first()
        .cloned()
        .unwrap_or_else(|| DEFAULT_DEVICE_NAME.into());
    let bt_mac = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| DEFAULT_BT_MAC.into());
    if device_name.is_empty()
        || device_name.chars().any(char::is_control)
        || bt_mac.is_empty()
        || bt_mac.len() > 32
        || bt_mac.chars().any(char::is_control)
    {
        return Err("invalid attach device_name or bt_mac");
    }
    Ok(SimAction::Attach {
        device_name,
        bt_mac,
    })
}

fn parse_call_args(args: &[String]) -> Result<SimAction, &'static str> {
    let status = match args[0].as_str() {
        "idle" => CallStatus::Idle,
        "dialing" => CallStatus::Dialing,
        "incoming" | "ringing" => CallStatus::Incoming,
        "active" => CallStatus::Active,
        "holding" | "held" => CallStatus::Holding,
        "disconnecting" => CallStatus::Disconnecting,
        _ => return Err("unknown call state"),
    };
    Ok(SimAction::Call {
        status,
        caller: args.get(1).cloned(),
    })
}

fn parse_time_args(args: &[String]) -> Result<SimAction, &'static str> {
    if args[0] == "off" {
        if args.len() != 1 {
            return Err("time off takes no extra arguments");
        }
        return Ok(SimAction::Time {
            utc_ms: None,
            utc_offset_min: None,
            dst_offset_min: None,
        });
    }
    Ok(SimAction::Time {
        utc_ms: Some(args[0].parse().map_err(|_| "invalid utc_ms")?),
        utc_offset_min: match args.get(1) {
            Some(s) => Some(s.parse().map_err(|_| "invalid utc_offset_min")?),
            None => None,
        },
        dst_offset_min: match args.get(2) {
            Some(s) => Some(s.parse().map_err(|_| "invalid dst_offset_min")?),
            None => None,
        },
    })
}

/// Parses one simulator DSL line (`Ok(None)` for blank or comment lines; fail-closed on errors).
pub(crate) fn parse_sim_line(line: &str) -> Result<Option<SimAction>, &'static str> {
    let toks = split_dsl_tokens(line)?;
    if toks.is_empty() {
        return Ok(None);
    }
    let args = &toks[1..];
    let action = match toks[0].as_str() {
        "wait-client" if args.len() <= 1 => SimAction::WaitClient {
            timeout_ms: match args.first() {
                Some(s) => s.parse().map_err(|_| "invalid timeout_ms")?,
                None => DEFAULT_WAIT_CLIENT_TIMEOUT_MS,
            },
        },
        "sleep" if args.len() == 1 => SimAction::Sleep {
            ms: args[0].parse().map_err(|_| "invalid sleep ms")?,
        },
        "attach" if args.len() <= 2 => parse_attach_args(args)?,
        "disconnect" if args.is_empty() => SimAction::Disconnect,
        "pairing" if args.len() == 1 => SimAction::Pairing {
            active: parse_on_off(&args[0])?,
        },
        "call" if (1..=2).contains(&args.len()) => parse_call_args(args)?,
        "alt-audio" if args.len() == 1 => SimAction::AltAudio {
            active: parse_on_off(&args[0])?,
        },
        "route-guidance" if !args.is_empty() => parse_route_guidance_args(args)?,
        "oem-exit" if args.is_empty() => SimAction::OemExit,
        "radio-priority" if args.len() == 1 => SimAction::RadioPriority {
            wifi_priority: match args[0].as_str() {
                "wifi" => true,
                "bt" | "balanced" => false,
                _ => return Err("expected wifi|bt|balanced"),
            },
        },
        "location" if !args.is_empty() => parse_location_args(args)?,
        "speech" if args.len() == 1 => SimAction::Speech {
            mode: match args[0].as_str() {
                "off" => None,
                "speaking" => Some(SpeechMode::Speaking),
                "recognizing" => Some(SpeechMode::Recognizing),
                _ => return Err("expected off|speaking|recognizing"),
            },
        },
        "time" if (1..=3).contains(&args.len()) => parse_time_args(args)?,
        "quit" if args.is_empty() => SimAction::Quit,
        _ => return Err("unknown command or invalid argument count"),
    };
    Ok(Some(action))
}

pub(crate) fn parse_sim_script(src: &str) -> Result<Vec<SimAction>, (usize, &'static str)> {
    let mut actions = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        match parse_sim_line(line) {
            Ok(Some(act)) => actions.push(act),
            Ok(None) => {}
            Err(e) => return Err((idx + 1, e)),
        }
    }
    Ok(actions)
}
