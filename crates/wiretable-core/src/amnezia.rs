use anyhow::{Context, Result};
use base64::Engine as _;
use flate2::read::{GzDecoder, ZlibDecoder};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use crate::config::WireGuardProfile;

/// Minimum `S1`–`S4` padding size required when `HeaderProtectionKey` (AWG 3.0+) is enabled,
/// since the first 12 bytes of the padding prefix supply the ChaCha20 nonce.
pub const HEADER_PROTECTION_MIN_PADDING: u16 = 12;

/// Detected protocol generation based on active parameters in a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AmneziaProtocol {
    WireGuard,
    AmneziaWg1_0,
    AmneziaWg1_5,
    AmneziaWg2_0,
    AmneziaWg3_0,
    AmneziaWg3_1,
}

impl AmneziaProtocol {
    pub fn is_amnezia(self) -> bool {
        !matches!(self, Self::WireGuard)
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::WireGuard => "WireGuard",
            Self::AmneziaWg1_0 => "AmneziaWG 1.0",
            Self::AmneziaWg1_5 => "AmneziaWG 1.5",
            Self::AmneziaWg2_0 => "AmneziaWG 2.0",
            Self::AmneziaWg3_0 => "AmneziaWG 3.0",
            Self::AmneziaWg3_1 => "AmneziaWG 3.1",
        }
    }
}

/// Complete AmneziaWG 1.0 / 1.5 / 2.0 / 3.0 / 3.1 interface obfuscation configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmneziaConfig {
    // --- AWG 1.0: Junk packets & handshake padding + custom message headers ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jc: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jmin: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jmax: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s1: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s2: Option<u16>,
    /// Single `u32` (AWG 1.0/1.5) or `lo-hi` inclusive range (AWG 2.0+)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h4: Option<String>,

    // --- AWG 1.5: CPS protocol-imitation signature packets & legacy 1.5 beta fields ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i5: Option<String>,
    /// Legacy AWG 1.5 beta fields (`J1`–`J3`, `ITime`) — preserved and seamlessly translated at runtime
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub j1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub j2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub j3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub itime: Option<u32>,

    // --- AWG 2.0: Cookie & transport padding (`S3`, `S4`) + dynamic `H1`–`H4` ranges ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s4: Option<u16>,

    // --- AWG 3.0: Header protection (ChaCha20), content padding addition, randomized timers ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_protection_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_padding_addition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekey_after_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekey_timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_after_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_handshake_attempts: Option<String>,

    // --- AWG 3.1: Random trailers & cookie reply suppression ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub random_trailers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_cookies: Option<bool>,
}

impl AmneziaConfig {
    /// True if any AmneziaWG parameter is configured on `[Interface]`.
    pub fn is_active(&self) -> bool {
        self.jc.is_some_and(|v| v > 0)
            || self.jmin.is_some_and(|v| v > 0)
            || self.jmax.is_some_and(|v| v > 0)
            || self.s1.is_some_and(|v| v > 0)
            || self.s2.is_some_and(|v| v > 0)
            || self.s3.is_some_and(|v| v > 0)
            || self.s4.is_some_and(|v| v > 0)
            || is_non_default_header(self.h1.as_deref(), "1")
            || is_non_default_header(self.h2.as_deref(), "2")
            || is_non_default_header(self.h3.as_deref(), "3")
            || is_non_default_header(self.h4.as_deref(), "4")
            || has_non_empty(&self.i1)
            || has_non_empty(&self.i2)
            || has_non_empty(&self.i3)
            || has_non_empty(&self.i4)
            || has_non_empty(&self.i5)
            || has_non_empty(&self.j1)
            || has_non_empty(&self.j2)
            || has_non_empty(&self.j3)
            || self.itime.is_some()
            || self.has_active_header_protection()
            || has_non_zero_range(&self.content_padding_addition)
            || has_non_zero_range(&self.rekey_after_time)
            || has_non_zero_range(&self.rekey_timeout)
            || has_non_zero_range(&self.reject_after_time)
            || has_non_zero_range(&self.keepalive_timeout)
            || has_non_zero_range(&self.max_handshake_attempts)
            || self.random_trailers.unwrap_or(false)
            || self.disable_cookies.unwrap_or(false)
    }

    /// True if `HeaderProtectionKey` is set and does not decode to 32 zero bytes.
    pub fn has_active_header_protection(&self) -> bool {
        let Some(raw) = self.header_protection_key.as_deref().map(str::trim) else {
            return false;
        };
        if raw.is_empty() {
            return false;
        }
        match decode_32_byte_key(raw) {
            Ok(bytes) => bytes.iter().any(|&b| b != 0),
            Err(_) => true, // Invalid key still counts as attempted HPK so validation flags it
        }
    }

    /// True if any legacy AWG 1.5 beta keys (`J1`–`J3`, `ITime`, or `<c>` counter tags) exist.
    pub fn has_legacy_1_5_fields(&self) -> bool {
        has_non_empty(&self.j1)
            || has_non_empty(&self.j2)
            || has_non_empty(&self.j3)
            || self.itime.is_some()
            || [&self.i1, &self.i2, &self.i3, &self.i4, &self.i5]
                .into_iter()
                .flatten()
                .any(|s| contains_legacy_counter_tag(s))
    }

    /// Detect the highest AmneziaWG protocol generation used by this config + peer flags.
    pub fn detected_protocol(
        &self,
        peer_keepalive: Option<&str>,
        peer_advanced_security: Option<bool>,
    ) -> AmneziaProtocol {
        if self.random_trailers.unwrap_or(false) || self.disable_cookies.unwrap_or(false) {
            return AmneziaProtocol::AmneziaWg3_1;
        }

        let keepalive_is_range = peer_keepalive
            .map(str::trim)
            .is_some_and(|s| s.contains('-') && parse_u32_range(s).is_ok());

        if self.has_active_header_protection()
            || has_non_zero_range(&self.content_padding_addition)
            || has_non_zero_range(&self.rekey_after_time)
            || has_non_zero_range(&self.rekey_timeout)
            || has_non_zero_range(&self.reject_after_time)
            || has_non_zero_range(&self.keepalive_timeout)
            || has_non_zero_range(&self.max_handshake_attempts)
            || keepalive_is_range
            || peer_advanced_security.unwrap_or(false)
        {
            return AmneziaProtocol::AmneziaWg3_0;
        }

        let has_ranged_header = [&self.h1, &self.h2, &self.h3, &self.h4]
            .into_iter()
            .flatten()
            .any(|h| h.trim().contains('-'));

        if self.s3.is_some_and(|v| v > 0) || self.s4.is_some_and(|v| v > 0) || has_ranged_header {
            return AmneziaProtocol::AmneziaWg2_0;
        }

        if has_non_empty(&self.i1)
            || has_non_empty(&self.i2)
            || has_non_empty(&self.i3)
            || has_non_empty(&self.i4)
            || has_non_empty(&self.i5)
            || self.has_legacy_1_5_fields()
        {
            return AmneziaProtocol::AmneziaWg1_5;
        }

        if self.is_active() {
            return AmneziaProtocol::AmneziaWg1_0;
        }

        AmneziaProtocol::WireGuard
    }

    /// Return a runtime-normalized clone where legacy AWG 1.5 beta directives (`J1`–`J3`, `ITime`,
    /// and `<c>` counter tags) are seamlessly translated into valid AWG 2.0/3.x CPS chains (`I1`–`I5`)
    /// and deprecated keys removed so both embedded `awgtun` and system `awg-quick` run without error.
    pub fn normalized_for_runtime(&self) -> Self {
        let mut norm = self.clone();

        // 1. Collect existing I1..I5 slots
        let mut slots: [Option<String>; 5] = [
            clean_opt(&norm.i1),
            clean_opt(&norm.i2),
            clean_opt(&norm.i3),
            clean_opt(&norm.i4),
            clean_opt(&norm.i5),
        ];

        // 2. Translate legacy 1.5 beta J1..J3 into CPS chains and place into available I1..I5 slots
        for (preferred_idx, legacy_j) in [
            (0usize, clean_opt(&norm.j1)),
            (1usize, clean_opt(&norm.j2)),
            (2usize, clean_opt(&norm.j3)),
        ] {
            if let Some(j_val) = legacy_j {
                let cps = legacy_j_to_cps(&j_val);
                if slots[preferred_idx].is_none() {
                    slots[preferred_idx] = Some(cps);
                } else if let Some(empty_slot) = slots.iter_mut().find(|s| s.is_none()) {
                    *empty_slot = Some(cps);
                }
            }
        }

        // 3. Replace deprecated `<c>` packet-counter tags with deterministic 4-byte hex counters
        let mut counter: u32 = 1;
        for slot in &mut slots {
            if let Some(chain) = slot {
                *chain = translate_legacy_counter_tags(chain, &mut counter);
            }
        }

        norm.i1 = slots[0].take();
        norm.i2 = slots[1].take();
        norm.i3 = slots[2].take();
        norm.i4 = slots[3].take();
        norm.i5 = slots[4].take();
        norm.j1 = None;
        norm.j2 = None;
        norm.j3 = None;
        norm.itime = None;

        norm
    }
}

fn has_non_empty(opt: &Option<String>) -> bool {
    opt.as_deref().is_some_and(|s| !s.trim().is_empty())
}

fn clean_opt(opt: &Option<String>) -> Option<String> {
    opt.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn is_non_default_header(val: Option<&str>, default_val: &str) -> bool {
    let Some(trimmed) = val.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    trimmed != default_val
}

fn has_non_zero_range(opt: &Option<String>) -> bool {
    let Some(trimmed) = opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    match parse_u32_range(trimmed) {
        Ok((lo, hi)) => lo != 0 || hi != 0,
        Err(_) => true, // Flag invalid input as active so validator catches it
    }
}

/// Convert a legacy AWG 1.5 beta `J1`–`J3` string into a valid CPS chain.
fn legacy_j_to_cps(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('<') && trimmed.ends_with('>') {
        return trimmed.to_string();
    }
    if let Some(hex_body) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        if !hex_body.is_empty() && hex_body.chars().all(|c| c.is_ascii_hexdigit()) {
            let padded = if hex_body.len() % 2 == 0 {
                hex_body.to_ascii_lowercase()
            } else {
                format!("0{}", hex_body.to_ascii_lowercase())
            };
            return format!("<b 0x{}>", padded);
        }
    }
    format!("<b 0x{}>", hex::encode(trimmed.as_bytes()))
}

fn contains_legacy_counter_tag(chain: &str) -> bool {
    let mut rest = chain;
    while let Some(start) = rest.find('<') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('>') else {
            break;
        };
        if after[..end].trim().eq_ignore_ascii_case("c") {
            return true;
        }
        rest = &after[end + 1..];
    }
    false
}

fn translate_legacy_counter_tags(chain: &str, counter: &mut u32) -> String {
    if !contains_legacy_counter_tag(chain) {
        return chain.to_string();
    }
    let mut out = String::with_capacity(chain.len() + 16);
    let mut rest = chain;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('>') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let tag_inner = after[..end].trim();
        if tag_inner.eq_ignore_ascii_case("c") {
            let _ = write!(out, "<b 0x{:08x}>", *counter);
            *counter = counter.wrapping_add(1);
        } else {
            out.push('<');
            out.push_str(&after[..end]);
            out.push('>');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Parse a flexible boolean string (`on`/`off`, `true`/`false`, `1`/`0`, `yes`/`no`).
pub fn parse_awg_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "t" | "true" | "on" | "yes" => Some(true),
        "0" | "f" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

/// Format an AWG boolean in standard `.conf` form (`on` / `off`).
pub fn format_awg_bool(val: bool) -> &'static str {
    if val {
        "on"
    } else {
        "off"
    }
}

/// Parse a single `u32` or inclusive `lo-hi` `u32` range.
pub fn parse_u32_range(input: &str) -> Result<(u32, u32), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty value".to_string());
    }
    if let Some((lo_s, hi_s)) = trimmed.split_once('-') {
        if hi_s.contains('-') {
            return Err("expected `value` or `min-max`".to_string());
        }
        let lo = lo_s
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("invalid range start `{}`", lo_s.trim()))?;
        let hi = hi_s
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("invalid range end `{}`", hi_s.trim()))?;
        if hi < lo {
            return Err(format!("range end ({}) is smaller than start ({})", hi, lo));
        }
        Ok((lo, hi))
    } else {
        let v = trimmed
            .parse::<u32>()
            .map_err(|_| format!("expected decimal integer or `min-max`, got `{}`", trimmed))?;
        Ok((v, v))
    }
}

/// Decode a 32-byte key from Base64 (standard or URL-safe, padded or unpadded) or 64-char hex.
pub fn decode_32_byte_key(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        let vec = hex::decode(trimmed).map_err(|e| e.to_string())?;
        let arr: [u8; 32] = vec
            .try_into()
            .map_err(|_| "expected 32-byte hex key".to_string())?;
        return Ok(arr);
    }

    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(trimmed) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return Ok(arr);
            }
        }
    }

    Err("must be a valid 32-byte Base64 key (44 characters) or 64-character hex key".to_string())
}

/// Validate a CPS (`I1`–`I5`) chain string (accepting standard AWG 1.5–3.1 tags and legacy `<c>`).
pub fn validate_cps_chain(input: &str) -> Result<(), String> {
    let mut counter = 1u32;
    let normalized = translate_legacy_counter_tags(input.trim(), &mut counter);
    awgtun::amnezia::CpsChain::parse(&normalized)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Structured validation result for live GUI feedback and pre-connect checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AmneziaValidationReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl AmneziaValidationReport {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Validate all AmneziaWG 1.0–3.1 parameters on a `WireGuardProfile`.
pub fn validate_amnezia_profile(profile: &WireGuardProfile) -> AmneziaValidationReport {
    let mut report = AmneziaValidationReport::default();
    let awg = &profile.amnezia;

    if !profile.is_amnezia() {
        return report;
    }

    // 1. Junk validation (Jc, Jmin, Jmax)
    let jc = awg.jc.unwrap_or(0);
    let jmin = awg.jmin.unwrap_or(0);
    let jmax = awg.jmax.unwrap_or(0);
    if jc > 0 && jmin > jmax {
        report.errors.push(format!(
            "Jmin ({}) must not exceed Jmax ({}) when Jc > 0.",
            jmin, jmax
        ));
    }
    let eff_mtu = profile.mtu.unwrap_or(1420);
    if jc > 0 && u32::from(jmax) > eff_mtu {
        report.warnings.push(format!(
            "Jmax ({}) exceeds MTU ({}), which can cause IP fragmentation signatures.",
            jmax, eff_mtu
        ));
    }

    // 2. Header range parsing & overlap check (defaults 1..=4 for unset H1..H4, matching amneziawg-go)
    let header_specs = [
        ("H1", awg.h1.as_deref(), 1u32),
        ("H2", awg.h2.as_deref(), 2u32),
        ("H3", awg.h3.as_deref(), 3u32),
        ("H4", awg.h4.as_deref(), 4u32),
    ];
    let mut parsed_headers: Vec<(&str, (u32, u32))> = Vec::with_capacity(4);
    let any_header_set = header_specs
        .iter()
        .any(|(_, raw, _)| raw.is_some_and(|s| !s.trim().is_empty()));

    for (name, raw_opt, default_num) in header_specs {
        if let Some(raw) = raw_opt.map(str::trim).filter(|s| !s.is_empty()) {
            match parse_u32_range(raw) {
                Ok(range) => parsed_headers.push((name, range)),
                Err(reason) => report
                    .errors
                    .push(format!("Invalid {} header `{}`: {}.", name, raw, reason)),
            }
        } else {
            parsed_headers.push((name, (default_num, default_num)));
        }
    }

    if any_header_set && parsed_headers.len() == 4 {
        for i in 0..parsed_headers.len() {
            for j in (i + 1)..parsed_headers.len() {
                let (n1, (a_lo, a_hi)) = parsed_headers[i];
                let (n2, (b_lo, b_hi)) = parsed_headers[j];
                if a_lo <= b_hi && b_lo <= a_hi {
                    report.errors.push(format!(
                        "{} ({}-{}) and {} ({}-{}) ranges overlap; all four header ranges must be disjoint.",
                        n1, a_lo, a_hi, n2, b_lo, b_hi
                    ));
                }
            }
        }
    }

    // 3. CPS signature packets I1..I5
    for (name, val_opt) in [
        ("I1", &awg.i1),
        ("I2", &awg.i2),
        ("I3", &awg.i3),
        ("I4", &awg.i4),
        ("I5", &awg.i5),
    ] {
        if let Some(raw) = val_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if let Err(err) = validate_cps_chain(raw) {
                report
                    .errors
                    .push(format!("Invalid {} CPS signature: {}.", name, err));
            }
        }
    }

    // 4. AWG 3.0 HeaderProtectionKey & S1..S4 >= 12 requirement
    if let Some(hpk_raw) = awg
        .header_protection_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match decode_32_byte_key(hpk_raw) {
            Ok(bytes) => {
                if bytes.iter().any(|&b| b != 0) {
                    for (s_name, s_val) in [
                        ("S1", awg.s1.unwrap_or(0)),
                        ("S2", awg.s2.unwrap_or(0)),
                        ("S3", awg.s3.unwrap_or(0)),
                        ("S4", awg.s4.unwrap_or(0)),
                    ] {
                        if s_val < HEADER_PROTECTION_MIN_PADDING {
                            report.errors.push(format!(
                                "HeaderProtectionKey requires {} >= {} (currently {}) for the 12-byte ChaCha20 nonce.",
                                s_name, HEADER_PROTECTION_MIN_PADDING, s_val
                            ));
                        }
                    }
                }
            }
            Err(reason) => {
                report
                    .errors
                    .push(format!("Invalid HeaderProtectionKey: {}.", reason));
            }
        }
    }

    // 5. AWG 3.0 ContentPaddingAddition & Timing ranges
    for (name, val_opt) in [
        ("ContentPaddingAddition", &awg.content_padding_addition),
        ("RekeyAfterTime", &awg.rekey_after_time),
        ("RekeyTimeout", &awg.rekey_timeout),
        ("RejectAfterTime", &awg.reject_after_time),
        ("KeepaliveTimeout", &awg.keepalive_timeout),
        ("MaxHandshakeAttempts", &awg.max_handshake_attempts),
    ] {
        if let Some(raw) = val_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if let Err(reason) = parse_u32_range(raw) {
                report
                    .errors
                    .push(format!("Invalid {} `{}`: {}.", name, raw, reason));
            }
        }
    }

    // 6. Peer PersistentKeepalive (integer, range `lo-hi`, or `off`)
    if let Some(ka) = profile
        .persistent_keepalive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("off"))
    {
        if let Err(reason) = parse_u32_range(ka) {
            report.errors.push(format!(
                "Invalid PersistentKeepalive `{}`: {}.",
                ka, reason
            ));
        }
    }

    // 7. Friendly backward-compat notice for legacy AWG 1.5 beta parameters
    if awg.has_legacy_1_5_fields() {
        report.warnings.push(
            "Legacy AWG 1.5 directives (J1–J3 / ITime / <c>) detected — WireTable will automatically translate them at connect time.".to_string(),
        );
    }

    report
}

// ---------------------------------------------------------------------------
// One-Click AWG Parameter Generator & DPI Presets
// ---------------------------------------------------------------------------

/// High-level AmneziaWG profile generation presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmneziaPreset {
    /// AmneziaWG 1.0: Junk burst + S1/S2 padding + single custom H1–H4 identifiers.
    Awg1Basic,
    /// AmneziaWG 2.0: S1–S4 padding across all packet types + dynamic H1–H4 ranges.
    Awg2Dynamic,
    /// AmneziaWG 3.1 Full Stealth: ChaCha20 HeaderProtectionKey, S1–S4 >= 16, dynamic H1–H4 ranges,
    /// ContentPaddingAddition, RandomTrailers, and randomized session timers.
    Awg3_1Stealth,
    /// Clear all AmneziaWG parameters (revert to standard WireGuard).
    ResetStandardWg,
}

/// Client-only CPS (`I1`–`I5`) protocol-imitation decoy templates.
/// Because `I1`–`I5` are sender-only, these can be applied safely to any existing server profile!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpsDecoyPreset {
    /// QUIC v1 Initial Long-Header datagram imitation (UDP/443).
    QuicInitial,
    /// TLS 1.3 ClientHello record header imitation.
    TlsClientHello,
    /// Standard DNS A-record query imitation.
    DnsQuery,
    /// WebRTC / VoIP STUN Binding Request imitation.
    StunBinding,
    /// Multi-packet QUIC + HTTP/3 burst (`I1` + `I2`).
    Http3Burst,
}

fn rand_u32_range(lo: u32, hi: u32) -> u32 {
    if lo >= hi {
        return lo;
    }
    let mut buf = [0u8; 4];
    getrandom::fill(&mut buf).expect("OS CSPRNG failure");
    let raw = u32::from_le_bytes(buf);
    match (hi - lo).checked_add(1) {
        Some(span) => lo + (raw % span),
        None => raw,
    }
}

fn rand_u16_range(lo: u16, hi: u16) -> u16 {
    rand_u32_range(u32::from(lo), u32::from(hi)) as u16
}

/// Generate a fresh 32-byte cryptographically random Base64 `HeaderProtectionKey`.
pub fn generate_header_protection_key() -> String {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).expect("OS CSPRNG failure");
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// Generate four disjoint, randomized `H1`–`H4` ranges (`lo-hi`) in ascending bands.
fn generate_disjoint_header_ranges() -> (String, String, String, String) {
    let mut cursor = rand_u32_range(100_000, 5_000_000);
    let mut out = Vec::with_capacity(4);
    for _ in 0..4 {
        let start = cursor + rand_u32_range(5_000, 250_000);
        let width = rand_u32_range(2_000, 50_000);
        let end = start.saturating_add(width);
        out.push(format!("{}-{}", start, end));
        cursor = end;
    }
    (
        out[0].clone(),
        out[1].clone(),
        out[2].clone(),
        out[3].clone(),
    )
}

/// Apply an `AmneziaPreset` directly onto a `WireGuardProfile`.
pub fn apply_amnezia_preset(profile: &mut WireGuardProfile, preset: AmneziaPreset) {
    match preset {
        AmneziaPreset::ResetStandardWg => {
            profile.amnezia = AmneziaConfig::default();
            profile.advanced_security = None;
            if let Some(ka) = &profile.persistent_keepalive {
                if let Ok((lo, _)) = parse_u32_range(ka) {
                    if ka.contains('-') {
                        profile.persistent_keepalive = Some(lo.to_string());
                    }
                }
            }
        }
        AmneziaPreset::Awg1Basic => {
            let s1 = rand_u16_range(20, 72);
            let mut s2 = rand_u16_range(20, 84);
            if 148 + s1 == 92 + s2 {
                s2 += 7;
            }
            let base = rand_u32_range(10_000, 900_000_000);
            let h1 = base + rand_u32_range(10, 50_000);
            let h2 = h1 + rand_u32_range(100, 50_000);
            let h3 = h2 + rand_u32_range(100, 50_000);
            let h4 = h3 + rand_u32_range(100, 50_000);

            profile.amnezia = AmneziaConfig {
                jc: Some(rand_u16_range(4, 7)),
                jmin: Some(rand_u16_range(40, 64)),
                jmax: Some(rand_u16_range(100, 220)),
                s1: Some(s1),
                s2: Some(s2),
                h1: Some(h1.to_string()),
                h2: Some(h2.to_string()),
                h3: Some(h3.to_string()),
                h4: Some(h4.to_string()),
                ..Default::default()
            };
        }
        AmneziaPreset::Awg2Dynamic => {
            let s1 = rand_u16_range(20, 76);
            let mut s2 = rand_u16_range(20, 88);
            if 148 + s1 == 92 + s2 {
                s2 += 9;
            }
            let s3 = rand_u16_range(16, 60);
            let s4 = rand_u16_range(12, 36);
            let (h1, h2, h3, h4) = generate_disjoint_header_ranges();

            let existing_i1 = profile.amnezia.i1.clone();
            let existing_i2 = profile.amnezia.i2.clone();
            let existing_i3 = profile.amnezia.i3.clone();
            let existing_i4 = profile.amnezia.i4.clone();
            let existing_i5 = profile.amnezia.i5.clone();

            profile.amnezia = AmneziaConfig {
                jc: Some(rand_u16_range(5, 9)),
                jmin: Some(rand_u16_range(50, 80)),
                jmax: Some(rand_u16_range(130, 260)),
                s1: Some(s1),
                s2: Some(s2),
                s3: Some(s3),
                s4: Some(s4),
                h1: Some(h1),
                h2: Some(h2),
                h3: Some(h3),
                h4: Some(h4),
                i1: existing_i1,
                i2: existing_i2,
                i3: existing_i3,
                i4: existing_i4,
                i5: existing_i5,
                ..Default::default()
            };
        }
        AmneziaPreset::Awg3_1Stealth => {
            // S1..S4 must all be >= 12 when HeaderProtectionKey is enabled
            let s1 = rand_u16_range(24, 72);
            let mut s2 = rand_u16_range(24, 80);
            if 148 + s1 == 92 + s2 {
                s2 += 11;
            }
            let s3 = rand_u16_range(18, 52);
            let s4 = rand_u16_range(16, 36);
            let (h1, h2, h3, h4) = generate_disjoint_header_ranges();

            let i1 = profile.amnezia.i1.clone().or_else(|| {
                Some("<b 0xc00000000108><r 8><b 0x0000><t><r 120>".to_string())
            });

            profile.amnezia = AmneziaConfig {
                jc: Some(rand_u16_range(5, 9)),
                jmin: Some(rand_u16_range(56, 88)),
                jmax: Some(rand_u16_range(140, 260)),
                s1: Some(s1),
                s2: Some(s2),
                s3: Some(s3),
                s4: Some(s4),
                h1: Some(h1),
                h2: Some(h2),
                h3: Some(h3),
                h4: Some(h4),
                i1,
                i2: profile.amnezia.i2.clone(),
                i3: profile.amnezia.i3.clone(),
                i4: profile.amnezia.i4.clone(),
                i5: profile.amnezia.i5.clone(),
                header_protection_key: Some(generate_header_protection_key()),
                content_padding_addition: Some("0-64".to_string()),
                rekey_after_time: Some("115-145".to_string()),
                rekey_timeout: Some("4-8".to_string()),
                reject_after_time: Some("185-215".to_string()),
                keepalive_timeout: Some("10-22".to_string()),
                max_handshake_attempts: Some("15-22".to_string()),
                random_trailers: Some(true),
                disable_cookies: Some(false),
                ..Default::default()
            };
            if profile.persistent_keepalive.is_none() {
                profile.persistent_keepalive = Some("20-30".to_string());
            }
        }
    }
}

/// Apply a client-only CPS protocol-imitation decoy template (`I1`–`I5`) without modifying
/// server-matched parameters (`S1`–`S4`, `H1`–`H4`, `HeaderProtectionKey`).
pub fn apply_cps_decoy_preset(awg: &mut AmneziaConfig, preset: CpsDecoyPreset) {
    match preset {
        CpsDecoyPreset::QuicInitial => {
            awg.i1 = Some("<b 0xc00000000108><r 8><b 0x0000><t><r 128>".to_string());
        }
        CpsDecoyPreset::TlsClientHello => {
            awg.i1 = Some(
                "<b 0x16030100c8010000c40303><r 32><b 0x20><r 32><b 0x000213010100><r 114>"
                    .to_string(),
            );
        }
        CpsDecoyPreset::DnsQuery => {
            awg.i1 = Some(
                "<r 2><b 0x0100000100000000000003><rc 3><b 0x07><rc 7><b 0x03636f6d0000010001>"
                    .to_string(),
            );
        }
        CpsDecoyPreset::StunBinding => {
            awg.i1 = Some("<b 0x000100002112a442><r 12>".to_string());
        }
        CpsDecoyPreset::Http3Burst => {
            awg.i1 = Some("<b 0xc00000000108><r 8><b 0x0000><t><r 140>".to_string());
            awg.i2 = Some("<b 0x40><r 8><rc 12><r 64>".to_string());
        }
    }
}

/// Ensure `S1`–`S4` are all at least `HEADER_PROTECTION_MIN_PADDING` (12 bytes).
pub fn ensure_header_protection_min_paddings(awg: &mut AmneziaConfig) {
    if awg.s1.unwrap_or(0) < HEADER_PROTECTION_MIN_PADDING {
        awg.s1 = Some(rand_u16_range(16, 48));
    }
    if awg.s2.unwrap_or(0) < HEADER_PROTECTION_MIN_PADDING {
        awg.s2 = Some(rand_u16_range(16, 56));
    }
    if awg.s3.unwrap_or(0) < HEADER_PROTECTION_MIN_PADDING {
        awg.s3 = Some(rand_u16_range(16, 40));
    }
    if awg.s4.unwrap_or(0) < HEADER_PROTECTION_MIN_PADDING {
        awg.s4 = Some(rand_u16_range(16, 32));
    }
}

// ---------------------------------------------------------------------------
// AmneziaVPN `vpn://...` Share-Link Decoder & Encoder
// ---------------------------------------------------------------------------

/// Decoded Amnezia `vpn://` share link ready to save as a WireTable `.conf` profile.
#[derive(Debug, Clone)]
pub struct DecodedVpnUri {
    pub name: String,
    pub conf_content: String,
}

/// Decode an AmneziaVPN `vpn://...` share link (Qt `qCompress` 4-byte header + zlib + URL-safe Base64)
/// into a standard AmneziaWG / WireGuard `.conf` text and profile name.
pub fn decode_amnezia_vpn_uri(uri: &str) -> Result<DecodedVpnUri> {
    let mut cleaned: String = uri.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(rest) = cleaned
        .strip_prefix("vpn://")
        .or_else(|| cleaned.strip_prefix("VPN://"))
    {
        cleaned = rest.to_string();
    }
    let cleaned = cleaned.trim_matches('/');
    if cleaned.is_empty() {
        anyhow::bail!("Empty vpn:// share link");
    }

    let raw_bytes = decode_flexible_base64(cleaned)
        .context("Failed to Base64-decode vpn:// share link")?;

    let payload_text = decompress_amnezia_payload(&raw_bytes)
        .context("Failed to decompress vpn:// zlib payload")?;

    let trimmed_payload = payload_text.trim();
    // Direct .conf payload inside vpn:// (not wrapped in JSON)
    if !trimmed_payload.starts_with('{')
        && trimmed_payload.contains("[Interface]")
        && trimmed_payload.contains("[Peer]")
    {
        return Ok(DecodedVpnUri {
            name: "amnezia-vpn".to_string(),
            conf_content: ensure_trailing_newline(trimmed_payload),
        });
    }

    let root: serde_json::Value = serde_json::from_str(trimmed_payload)
        .context("Decoded vpn:// payload is not valid JSON or WireGuard INI")?;

    extract_conf_from_amnezia_json(&root)
}

/// Encode a JSON configuration into a Qt `qCompress`-compatible `vpn://...` string (useful for tests & export).
pub fn encode_amnezia_vpn_uri(json_payload: &str) -> Result<String> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    let raw = json_payload.as_bytes();
    let mut buf = Vec::with_capacity(raw.len() + 16);
    buf.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    let mut encoder = ZlibEncoder::new(&mut buf, Compression::default());
    encoder.write_all(raw)?;
    encoder.finish()?;

    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&buf);
    Ok(format!("vpn://{}", b64))
}

/// Universal importer for clipboard text, QR code text payloads, raw `.conf` text,
/// Amnezia JSON containers, and `vpn://...` share links.
pub fn decode_import_payload(input: &str) -> Result<DecodedVpnUri> {
    let normalized = strip_markdown_fences(&input.replace("\r\n", "\n"));
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        anyhow::bail!("Clipboard is empty");
    }

    // 1. Detect unsupported non-WireGuard proxy URI schemes with a clear, friendly message
    let lower = trimmed.to_ascii_lowercase();
    for (scheme, proto_label) in [
        ("vless://", "VLESS (Xray / sing-box)"),
        ("vmess://", "VMess (V2Ray / Xray)"),
        ("trojan://", "Trojan"),
        ("ss://", "Shadowsocks"),
        ("ssr://", "ShadowsocksR"),
        ("hysteria2://", "Hysteria2"),
        ("hy2://", "Hysteria2"),
        ("hysteria://", "Hysteria"),
        ("tuic://", "TUIC"),
        ("socks5://", "SOCKS5"),
        ("socks://", "SOCKS"),
        ("http://", "HTTP URL"),
        ("https://", "HTTPS URL"),
    ] {
        if lower.starts_with(scheme) {
            anyhow::bail!(
                "Detected a {} link ({}), not a WireGuard or AmneziaWG configuration.",
                proto_label,
                scheme.trim_end_matches("://")
            );
        }
    }

    // 2. Raw WireGuard / AmneziaWG INI configuration (`[Interface]` ... `[Peer]`)
    if contains_ini_interface_section(trimmed) {
        let parsed = crate::config::parse_wireguard_conf_str(
            trimmed,
            std::path::Path::new("clipboard.conf"),
        )
        .context("Failed to parse raw WireGuard / AmneziaWG configuration")?;

        if parsed
            .private_key
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            anyhow::bail!("Raw configuration is missing `PrivateKey` in [Interface]");
        }
        if parsed
            .public_key
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            anyhow::bail!("Raw configuration is missing `PublicKey` in [Peer]");
        }

        let suggested_name = if parsed.explicit_name && !parsed.name.trim().is_empty() {
            parsed.name.trim().to_string()
        } else if let Some(ep) = parsed.endpoint.as_deref() {
            let host = extract_endpoint_host(ep);
            let prefix = if parsed.is_amnezia() { "awg" } else { "wg" };
            if host.is_empty() {
                prefix.to_uppercase()
            } else {
                format!("{}-{}", prefix, host)
            }
        } else if parsed.is_amnezia() {
            "AmneziaWG".to_string()
        } else {
            "WireGuard".to_string()
        };

        return Ok(DecodedVpnUri {
            name: suggested_name,
            conf_content: ensure_trailing_newline(trimmed),
        });
    }

    // 2b. Single-line `wireguard://`, `wg://`, or `awg://` share URI
    if lower.starts_with("wireguard://") || lower.starts_with("wg://") || lower.starts_with("awg://")
    {
        return decode_wg_or_awg_scheme_uri(trimmed);
    }

    // 3. Raw Amnezia JSON container directly in clipboard
    if trimmed.starts_with('{') {
        if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            return extract_conf_from_amnezia_json(&json_val);
        }
    }

    // 4. `vpn://...` share link (or bare Base64+Qt-zlib Amnezia container)
    if lower.starts_with("vpn://") {
        return decode_amnezia_vpn_uri(trimmed);
    }

    // Try bare Base64+zlib Amnezia container only if it looks like single-token Base64
    if !trimmed.contains('\n') && trimmed.len() >= 24 {
        if let Ok(decoded) = decode_amnezia_vpn_uri(trimmed) {
            return Ok(decoded);
        }
    }

    anyhow::bail!(
        "Clipboard does not contain a valid WireGuard/AmneziaWG raw config ([Interface]/[Peer]) or vpn:// link."
    )
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decode `wireguard://<privkey>@<host>:<port>?address=...&publickey=...&jc=...#Name` (and `wg://` / `awg://`).
fn decode_wg_or_awg_scheme_uri(uri: &str) -> Result<DecodedVpnUri> {
    let (_, rest) = uri
        .split_once("://")
        .context("Invalid WireGuard/AWG URI")?;
    let (before_frag, frag_opt) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(percent_decode(b).trim().to_string())),
        None => (rest, None),
    };
    let (authority, query) = match before_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (before_frag, ""),
    };
    let (priv_enc, endpoint) = authority
        .rsplit_once('@')
        .context("WireGuard/AWG URI must be formatted as <scheme>://<private_key>@<host>:<port>?...")?;
    let priv_key = percent_decode(priv_enc).trim().replace(' ', "+");

    let mut address = String::from("10.0.0.2/32");
    let mut dns: Option<String> = None;
    let mut mtu: Option<String> = None;
    let mut pub_key: Option<String> = None;
    let mut psk: Option<String> = None;
    let mut allowed_ips = String::from("0.0.0.0/0, ::/0");
    let mut keepalive: Option<String> = None;
    let mut awg_lines: Vec<String> = Vec::new();

    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode(k_raw).trim().to_ascii_lowercase();
        let v = percent_decode(v_raw).trim().to_string();
        if v.is_empty() {
            continue;
        }
        match k.as_str() {
            "address" | "ip" => address = v,
            "dns" => dns = Some(v),
            "mtu" => mtu = Some(v),
            "publickey" | "public_key" | "pbk" => pub_key = Some(v.replace(' ', "+")),
            "presharedkey" | "preshared_key" | "psk" => psk = Some(v.replace(' ', "+")),
            "allowedips" | "allowed_ips" => allowed_ips = v,
            "keepalive" | "persistentkeepalive" | "persistent_keepalive" => keepalive = Some(v),
            "jc" => awg_lines.push(format!("Jc = {}", v)),
            "jmin" => awg_lines.push(format!("Jmin = {}", v)),
            "jmax" => awg_lines.push(format!("Jmax = {}", v)),
            "s1" => awg_lines.push(format!("S1 = {}", v)),
            "s2" => awg_lines.push(format!("S2 = {}", v)),
            "s3" => awg_lines.push(format!("S3 = {}", v)),
            "s4" => awg_lines.push(format!("S4 = {}", v)),
            "h1" => awg_lines.push(format!("H1 = {}", v)),
            "h2" => awg_lines.push(format!("H2 = {}", v)),
            "h3" => awg_lines.push(format!("H3 = {}", v)),
            "h4" => awg_lines.push(format!("H4 = {}", v)),
            "i1" => awg_lines.push(format!("I1 = {}", v)),
            "i2" => awg_lines.push(format!("I2 = {}", v)),
            "i3" => awg_lines.push(format!("I3 = {}", v)),
            "i4" => awg_lines.push(format!("I4 = {}", v)),
            "i5" => awg_lines.push(format!("I5 = {}", v)),
            "headerprotectionkey" | "header_protection_key" | "hpk" => {
                awg_lines.push(format!("HeaderProtectionKey = {}", v.replace(' ', "+")))
            }
            "contentpaddingaddition" | "content_padding_addition" => {
                awg_lines.push(format!("ContentPaddingAddition = {}", v))
            }
            "randomtrailers" | "random_trailers" => {
                awg_lines.push(format!("RandomTrailers = {}", v))
            }
            "disablecookies" | "disable_cookies" => {
                awg_lines.push(format!("DisableCookies = {}", v))
            }
            _ => {}
        }
    }

    let pub_key = pub_key.context("WireGuard/AWG URI is missing `publickey=` query parameter")?;
    let host = extract_endpoint_host(endpoint);
    let name = frag_opt
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if !host.is_empty() {
                format!("{}-{}", if awg_lines.is_empty() { "wg" } else { "awg" }, host)
            } else {
                "Imported Profile".to_string()
            }
        });

    let mut conf = String::new();
    let _ = writeln!(conf, "# Name = {}", name);
    let _ = writeln!(conf, "[Interface]");
    let _ = writeln!(conf, "PrivateKey = {}", priv_key);
    let _ = writeln!(conf, "Address = {}", address);
    if let Some(d) = dns {
        let _ = writeln!(conf, "DNS = {}", d);
    }
    if let Some(m) = mtu {
        let _ = writeln!(conf, "MTU = {}", m);
    }
    for line in awg_lines {
        let _ = writeln!(conf, "{}", line);
    }
    let _ = writeln!(conf, "\n[Peer]");
    let _ = writeln!(conf, "PublicKey = {}", pub_key);
    if let Some(p) = psk {
        let _ = writeln!(conf, "PresharedKey = {}", p);
    }
    if !endpoint.trim().is_empty() {
        let _ = writeln!(conf, "Endpoint = {}", endpoint.trim());
    }
    let _ = writeln!(conf, "AllowedIPs = {}", allowed_ips);
    if let Some(ka) = keepalive {
        let _ = writeln!(conf, "PersistentKeepalive = {}", ka);
    }

    Ok(DecodedVpnUri {
        name,
        conf_content: conf,
    })
}

fn strip_markdown_fences(s: &str) -> String {
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        if let Some(end_fence) = rest.rfind("```") {
            let after_first_nl = rest.find('\n').map(|idx| &rest[idx + 1..end_fence]);
            if let Some(inner) = after_first_nl {
                return inner.trim().to_string();
            }
        }
    }
    trimmed.to_string()
}

fn contains_ini_interface_section(s: &str) -> bool {
    s.lines()
        .any(|l| l.trim().eq_ignore_ascii_case("[Interface]"))
}

fn extract_endpoint_host(ep: &str) -> String {
    let trimmed = ep.trim();
    if let Some(bracketed) = trimmed.strip_prefix('[') {
        if let Some((host, _)) = bracketed.split_once(']') {
            return host.to_string();
        }
    }
    trimmed
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}

fn decode_flexible_base64(input: &str) -> Result<Vec<u8>> {
    // Normalize standard Base64 `+`/`/` into URL-safe `-`/`_` and strip `=` padding
    let url_norm: String = input
        .chars()
        .filter(|&c| c != '=')
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();

    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(url_norm.as_bytes())
        .map_err(Into::into)
}

fn decompress_amnezia_payload(bytes: &[u8]) -> Result<String> {
    // 1. Standard Amnezia Qt qCompress: 4-byte big-endian uncompressed size + zlib stream
    if bytes.len() > 4 {
        let mut out = String::new();
        if ZlibDecoder::new(&bytes[4..])
            .read_to_string(&mut out)
            .is_ok()
            && !out.trim().is_empty()
        {
            return Ok(out);
        }
    }

    // 2. Raw zlib without 4-byte Qt header
    {
        let mut out = String::new();
        if ZlibDecoder::new(bytes).read_to_string(&mut out).is_ok() && !out.trim().is_empty() {
            return Ok(out);
        }
    }

    // 3. Gzip stream fallback
    {
        let mut out = String::new();
        if GzDecoder::new(bytes).read_to_string(&mut out).is_ok() && !out.trim().is_empty() {
            return Ok(out);
        }
    }

    // 4. Plain uncompressed UTF-8 JSON / INI fallback
    if let Ok(s) = std::str::from_utf8(bytes) {
        if s.trim_start().starts_with('{') || s.contains("[Interface]") {
            return Ok(s.to_string());
        }
    }

    anyhow::bail!("Unrecognized compressed stream in vpn:// link")
}

fn extract_conf_from_amnezia_json(root: &serde_json::Value) -> Result<DecodedVpnUri> {
    let host_name = json_str(root, "hostName").unwrap_or_default();
    let dns1 = json_str(root, "dns1").unwrap_or_else(|| "1.1.1.1".to_string());
    let dns2 = json_str(root, "dns2").unwrap_or_else(|| "1.0.0.1".to_string());

    let profile_name = json_str(root, "description")
        .or_else(|| json_str(root, "name"))
        .filter(|s| !s.trim().is_empty())
        .or_else(|| (!host_name.is_empty()).then(|| format!("Amnezia {}", host_name)))
        .unwrap_or_else(|| "AmneziaWG".to_string());

    // Locate the AWG or WireGuard container config object
    let proto_obj = find_awg_or_wg_object(root)
        .context("This vpn:// container does not contain an AmneziaWG or WireGuard configuration")?;

    // Unwrap `last_config` if present (often double-encoded JSON string)
    let inner_cfg: serde_json::Value = match proto_obj.get("last_config") {
        Some(serde_json::Value::String(s)) => {
            if s.contains("[Interface]") && !s.trim_start().starts_with('{') {
                return finalize_decoded_conf(&profile_name, s, &dns1, &dns2, proto_obj);
            }
            serde_json::from_str(s).context("Failed to parse inner `last_config` JSON")?
        }
        Some(obj @ serde_json::Value::Object(_)) => obj.clone(),
        _ => proto_obj.clone(),
    };

    if let Some(raw_ini) = json_str(&inner_cfg, "config") {
        return finalize_decoded_conf(&profile_name, &raw_ini, &dns1, &dns2, &inner_cfg);
    }

    // Fallback: synthesize INI directly from structured JSON fields (`client_priv_key`, `server_pub_key`, etc.)
    let priv_key = json_str(&inner_cfg, "client_priv_key")
        .or_else(|| json_str(&inner_cfg, "PrivateKey"))
        .context("Missing `config` or `client_priv_key` in Amnezia vpn:// payload")?;
    let pub_key = json_str(&inner_cfg, "server_pub_key")
        .or_else(|| json_str(&inner_cfg, "PublicKey"))
        .context("Missing `server_pub_key` in Amnezia vpn:// payload")?;
    let client_ip = json_str(&inner_cfg, "client_ip")
        .or_else(|| json_str(&inner_cfg, "Address"))
        .unwrap_or_else(|| "10.8.1.2/32".to_string());
    let endpoint_host = json_str(&inner_cfg, "hostName")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| host_name.clone());
    let port = json_val_to_string(inner_cfg.get("port").or_else(|| proto_obj.get("port")))
        .unwrap_or_else(|| "51820".to_string());

    let mut ini = String::new();
    let _ = writeln!(ini, "[Interface]");
    let _ = writeln!(ini, "PrivateKey = {}", priv_key);
    let _ = writeln!(
        ini,
        "Address = {}",
        if client_ip.contains('/') {
            client_ip
        } else {
            format!("{}/32", client_ip)
        }
    );
    let _ = writeln!(ini, "DNS = {}, {}", dns1, dns2);
    if let Some(mtu) = json_val_to_string(inner_cfg.get("mtu").or_else(|| proto_obj.get("mtu"))) {
        let _ = writeln!(ini, "MTU = {}", mtu);
    }

    let _ = writeln!(ini, "\n[Peer]");
    let _ = writeln!(ini, "PublicKey = {}", pub_key);
    if let Some(psk) = json_str(&inner_cfg, "psk_key").or_else(|| json_str(&inner_cfg, "PresharedKey")) {
        if !psk.is_empty() {
            let _ = writeln!(ini, "PresharedKey = {}", psk);
        }
    }
    if !endpoint_host.is_empty() {
        let _ = writeln!(ini, "Endpoint = {}:{}", endpoint_host, port);
    }
    let allowed = json_str(&inner_cfg, "allowed_ips")
        .unwrap_or_else(|| "0.0.0.0/0, ::/0".to_string());
    let _ = writeln!(ini, "AllowedIPs = {}", allowed);
    let _ = writeln!(
        ini,
        "PersistentKeepalive = {}",
        json_val_to_string(inner_cfg.get("persistent_keep_alive")).unwrap_or_else(|| "25".to_string())
    );

    finalize_decoded_conf(&profile_name, &ini, &dns1, &dns2, &inner_cfg)
}

fn find_awg_or_wg_object(root: &serde_json::Value) -> Option<&serde_json::Value> {
    if let Some(containers) = root.get("containers").and_then(|c| c.as_array()) {
        // First pass: look for AmneziaWG container (`awg`, `amnezia-awg`, `awg2`, `awg3`)
        for c in containers {
            for key in ["awg", "amnezia-awg", "awg2", "awg3"] {
                if let Some(obj) = c.get(key) {
                    return Some(obj);
                }
            }
            if json_str(c, "container")
                .is_some_and(|name| name.to_ascii_lowercase().contains("awg"))
            {
                return Some(c);
            }
        }
        // Second pass: standard WireGuard container inside Amnezia
        for c in containers {
            if let Some(obj) = c.get("wireguard") {
                return Some(obj);
            }
            if json_str(c, "container")
                .is_some_and(|name| name.to_ascii_lowercase().contains("wireguard"))
            {
                return Some(c);
            }
        }
    }

    for key in ["awg", "wireguard"] {
        if let Some(obj) = root.get(key) {
            return Some(obj);
        }
    }

    if root.get("last_config").is_some()
        || root.get("config").is_some()
        || root.get("client_priv_key").is_some()
    {
        return Some(root);
    }

    None
}

fn finalize_decoded_conf(
    profile_name: &str,
    raw_ini: &str,
    dns1: &str,
    dns2: &str,
    extra_json: &serde_json::Value,
) -> Result<DecodedVpnUri> {
    let mut conf = raw_ini
        .replace("$PRIMARY_DNS", dns1)
        .replace("$SECONDARY_DNS", dns2);

    // Merge any AWG parameters present as sibling JSON fields if missing from the INI text
    let awg_json_keys = [
        ("Jc", "Jc"),
        ("Jmin", "Jmin"),
        ("Jmax", "Jmax"),
        ("S1", "S1"),
        ("S2", "S2"),
        ("S3", "S3"),
        ("S4", "S4"),
        ("H1", "H1"),
        ("H2", "H2"),
        ("H3", "H3"),
        ("H4", "H4"),
        ("I1", "I1"),
        ("I2", "I2"),
        ("I3", "I3"),
        ("I4", "I4"),
        ("I5", "I5"),
        ("HeaderProtectionKey", "HeaderProtectionKey"),
        ("ContentPaddingAddition", "ContentPaddingAddition"),
        ("RekeyAfterTime", "RekeyAfterTime"),
        ("RekeyTimeout", "RekeyTimeout"),
        ("RejectAfterTime", "RejectAfterTime"),
        ("KeepaliveTimeout", "KeepaliveTimeout"),
        ("MaxHandshakeAttempts", "MaxHandshakeAttempts"),
        ("RandomTrailers", "RandomTrailers"),
        ("DisableCookies", "DisableCookies"),
    ];

    let mut missing_lines = Vec::new();
    let lower_conf = conf.to_ascii_lowercase();
    for (json_k, ini_k) in awg_json_keys {
        let val_opt = extra_json
            .get(json_k)
            .or_else(|| extra_json.get(&json_k.to_ascii_lowercase()))
            .and_then(|v| json_val_to_string(Some(v)));
        if let Some(val) = val_opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
            let needle = format!("{} =", ini_k.to_ascii_lowercase());
            let needle_compact = format!("{}=", ini_k.to_ascii_lowercase());
            if !lower_conf.contains(&needle) && !lower_conf.contains(&needle_compact) {
                missing_lines.push(format!("{} = {}", ini_k, val));
            }
        }
    }

    if !missing_lines.is_empty() {
        let mut patched = Vec::new();
        let mut injected = false;
        for line in conf.lines() {
            patched.push(line.to_string());
            if !injected && line.trim().eq_ignore_ascii_case("[Interface]") {
                patched.extend(missing_lines.clone());
                injected = true;
            }
        }
        conf = patched.join("\n");
    }

    // Prepend `# Name = ...` so WireTable preserves the server description
    if !conf
        .lines()
        .take_while(|l| !l.trim().starts_with('['))
        .any(|l| l.trim().starts_with('#') && l.to_ascii_lowercase().contains("name"))
    {
        conf = format!("# Name = {}\n{}", profile_name.trim(), conf.trim_start());
    }

    Ok(DecodedVpnUri {
        name: profile_name.trim().to_string(),
        conf_content: ensure_trailing_newline(&conf),
    })
}

fn json_str(v: &serde_json::Value, key: &str) -> Option<String> {
    json_val_to_string(v.get(key))
}

fn json_val_to_string(v: Option<&serde_json::Value>) -> Option<String> {
    match v? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(if *b { "on".to_string() } else { "off".to_string() }),
        _ => None,
    }
}

fn ensure_trailing_newline(s: &str) -> String {
    let mut out = s.trim_end().to_string();
    out.push('\n');
    out
}

// ---------------------------------------------------------------------------
// UAPI `set=1` Builder for Embedded Pure-Rust `awgtun` Engine
// ---------------------------------------------------------------------------

/// Build a complete WireGuard / AmneziaWG 1.0–3.1 UAPI `set=1` message block
/// (terminated by an empty line `\n`) from a parsed `WireGuardProfile`.
pub fn build_uapi_set_payload(profile: &WireGuardProfile, fwmark: u32) -> Result<String> {
    let report = validate_amnezia_profile(profile);
    if !report.is_valid() {
        anyhow::bail!(
            "Invalid AmneziaWG configuration: {}",
            report.errors.join(" ")
        );
    }

    let priv_b64 = profile
        .private_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("Missing PrivateKey in [Interface]")?;
    let priv_bytes =
        decode_32_byte_key(priv_b64).map_err(|e| anyhow::anyhow!("Invalid PrivateKey: {}", e))?;

    let mut uapi = String::with_capacity(512);
    let _ = writeln!(uapi, "set=1");
    let _ = writeln!(uapi, "private_key={}", hex::encode(priv_bytes));
    if let Some(port) = profile.listen_port {
        let _ = writeln!(uapi, "listen_port={}", port);
    }
    if fwmark > 0 {
        // UAPI expects decimal fwmark (awgtun uses `val.parse::<u32>()`)
        let _ = writeln!(uapi, "fwmark={}", fwmark);
    }
    let _ = writeln!(uapi, "replace_peers=true");

    // Normalized AmneziaWG 1.0–3.1 interface parameters (translates legacy 1.5 J1..J3, ITime, <c>)
    let awg = profile.amnezia.normalized_for_runtime();
    if let Some(v) = awg.jc {
        let _ = writeln!(uapi, "jc={}", v);
    }
    if let Some(v) = awg.jmin {
        let _ = writeln!(uapi, "jmin={}", v);
    }
    if let Some(v) = awg.jmax {
        let _ = writeln!(uapi, "jmax={}", v);
    }
    if let Some(v) = awg.s1 {
        let _ = writeln!(uapi, "s1={}", v);
    }
    if let Some(v) = awg.s2 {
        let _ = writeln!(uapi, "s2={}", v);
    }
    if let Some(v) = awg.s3 {
        let _ = writeln!(uapi, "s3={}", v);
    }
    if let Some(v) = awg.s4 {
        let _ = writeln!(uapi, "s4={}", v);
    }
    for (k, h_opt) in [
        ("h1", &awg.h1),
        ("h2", &awg.h2),
        ("h3", &awg.h3),
        ("h4", &awg.h4),
    ] {
        if let Some(h) = h_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let _ = writeln!(uapi, "{}={}", k, h);
        }
    }
    for (k, i_opt) in [
        ("i1", &awg.i1),
        ("i2", &awg.i2),
        ("i3", &awg.i3),
        ("i4", &awg.i4),
        ("i5", &awg.i5),
    ] {
        if let Some(i_val) = i_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let _ = writeln!(uapi, "{}={}", k, i_val);
        }
    }
    if let Some(hpk_raw) = awg
        .header_protection_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let hpk_bytes = decode_32_byte_key(hpk_raw)
            .map_err(|e| anyhow::anyhow!("Invalid HeaderProtectionKey: {}", e))?;
        let _ = writeln!(uapi, "header_protection_key={}", hex::encode(hpk_bytes));
    }
    for (k, r_opt) in [
        ("content_padding_addition", &awg.content_padding_addition),
        ("rekey_after_time", &awg.rekey_after_time),
        ("rekey_timeout", &awg.rekey_timeout),
        ("reject_after_time", &awg.reject_after_time),
        ("keepalive_timeout", &awg.keepalive_timeout),
        ("max_handshake_attempts", &awg.max_handshake_attempts),
    ] {
        if let Some(r_val) = r_opt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let _ = writeln!(uapi, "{}={}", k, r_val);
        }
    }
    if let Some(rt) = awg.random_trailers {
        let _ = writeln!(uapi, "random_trailers={}", u8::from(rt));
    }
    if let Some(dc) = awg.disable_cookies {
        let _ = writeln!(uapi, "disable_cookies={}", u8::from(dc));
    }

    // Primary peer + any extra peers
    for peer in profile.all_peers() {
        let Some(pub_b64) = peer
            .public_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let pub_bytes = decode_32_byte_key(pub_b64)
            .map_err(|e| anyhow::anyhow!("Invalid Peer PublicKey: {}", e))?;
        let _ = writeln!(uapi, "public_key={}", hex::encode(pub_bytes));

        if let Some(psk_raw) = peer
            .preshared_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let psk_bytes = decode_32_byte_key(psk_raw)
                .map_err(|e| anyhow::anyhow!("Invalid Peer PresharedKey: {}", e))?;
            let _ = writeln!(uapi, "preshared_key={}", hex::encode(psk_bytes));
        }

        if let Some(ep_raw) = peer
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let resolved = resolve_endpoint_socket_addr(ep_raw)
                .with_context(|| format!("Failed to resolve peer Endpoint '{}'", ep_raw))?;
            let _ = writeln!(uapi, "endpoint={}", resolved);
        }

        let _ = writeln!(uapi, "replace_allowed_ips=true");
        for cidr_raw in &peer.allowed_ips {
            let normalized = normalize_cidr_entry(cidr_raw)?;
            let _ = writeln!(uapi, "allowed_ip={}", normalized);
        }

        if let Some(ka) = peer
            .persistent_keepalive
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("off") && *s != "0")
        {
            let _ = writeln!(uapi, "persistent_keepalive_interval={}", ka);
        }
    }

    // Terminating blank line required by WireGuard UAPI protocol
    uapi.push('\n');
    Ok(uapi)
}

fn resolve_endpoint_socket_addr(endpoint: &str) -> Result<SocketAddr> {
    if let Ok(addr) = endpoint.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let addrs: Vec<SocketAddr> = endpoint
        .to_socket_addrs()
        .with_context(|| format!("DNS lookup failed for '{}'", endpoint))?
        .collect();
    // Prefer IPv4 when dual-stack so standard NAT paths work reliably, else take first
    if let Some(v4) = addrs.iter().copied().find(|a| a.is_ipv4()) {
        return Ok(v4);
    }
    addrs
        .into_iter()
        .next()
        .with_context(|| format!("No IP addresses returned for '{}'", endpoint))
}

fn normalize_cidr_entry(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .with_context(|| format!("Invalid AllowedIPs address '{}'", trimmed))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .with_context(|| format!("Invalid AllowedIPs prefix '{}'", trimmed))?;
        let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max_prefix {
            anyhow::bail!("AllowedIPs prefix /{} out of bounds for {}", prefix, ip);
        }
        Ok(format!("{}/{}", ip, prefix))
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .with_context(|| format!("Invalid AllowedIPs address '{}'", trimmed))?;
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        Ok(format!("{}/{}", ip, prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{parse_wireguard_conf_str, serialize_wireguard_conf};
    use std::path::Path;

    #[test]
    fn test_protocol_detection_across_versions() {
        let wg = parse_wireguard_conf_str(
            "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n",
            Path::new("wg.conf"),
        )
        .unwrap();
        assert_eq!(wg.detected_protocol(), AmneziaProtocol::WireGuard);
        assert!(!wg.is_amnezia());

        // AWG 1.0
        let awg1 = parse_wireguard_conf_str(
            "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 25\nH1 = 100\nH2 = 200\nH3 = 300\nH4 = 400\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n",
            Path::new("awg1.conf"),
        )
        .unwrap();
        assert_eq!(awg1.detected_protocol(), AmneziaProtocol::AmneziaWg1_0);

        // AWG 1.5
        let awg15 = parse_wireguard_conf_str(
            "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nJc = 4\nJmin = 40\nJmax = 70\nI1 = <b 0xc0ffee><r 16>\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n",
            Path::new("awg15.conf"),
        )
        .unwrap();
        assert_eq!(awg15.detected_protocol(), AmneziaProtocol::AmneziaWg1_5);

        // AWG 2.0
        let awg2 = parse_wireguard_conf_str(
            "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nS1 = 16\nS2 = 24\nS3 = 12\nS4 = 8\nH1 = 1000-1999\nH2 = 2000-2999\nH3 = 3000-3999\nH4 = 4000-4999\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n",
            Path::new("awg2.conf"),
        )
        .unwrap();
        assert_eq!(awg2.detected_protocol(), AmneziaProtocol::AmneziaWg2_0);

        // AWG 3.0
        let hpk = generate_header_protection_key();
        let awg3 = parse_wireguard_conf_str(
            &format!(
                "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nS1 = 16\nS2 = 16\nS3 = 16\nS4 = 16\nHeaderProtectionKey = {}\nContentPaddingAddition = 0-48\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nPersistentKeepalive = 20-35\n",
                hpk
            ),
            Path::new("awg3.conf"),
        )
        .unwrap();
        assert_eq!(awg3.detected_protocol(), AmneziaProtocol::AmneziaWg3_0);

        // AWG 3.1
        let awg31 = parse_wireguard_conf_str(
            &format!(
                "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nS1 = 16\nS2 = 16\nS3 = 16\nS4 = 16\nHeaderProtectionKey = {}\nRandomTrailers = on\nDisableCookies = on\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n",
                hpk
            ),
            Path::new("awg31.conf"),
        )
        .unwrap();
        assert_eq!(awg31.detected_protocol(), AmneziaProtocol::AmneziaWg3_1);
        assert!(validate_amnezia_profile(&awg31).is_valid());
    }

    #[test]
    fn test_legacy_1_5_beta_auto_translation() {
        let conf = r#"[Interface]
PrivateKey = RGluZ0RvbmcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Jc = 3
Jmin = 40
Jmax = 80
J1 = <b 0x160301><c><r 12>
J2 = 0xdeadbeef
J3 = HELLO
ITime = 10

[Peer]
PublicKey = UHVibGljS2V5VGVzdAAAAAAAAAAAAAAAAAAAAAAAAAA=
Endpoint = 127.0.0.1:51820
AllowedIPs = 0.0.0.0/0
"#;
        let parsed = parse_wireguard_conf_str(conf, Path::new("legacy15.conf")).unwrap();
        assert!(parsed.amnezia.has_legacy_1_5_fields());
        let report = validate_amnezia_profile(&parsed);
        assert!(report.is_valid(), "errors: {:?}", report.errors);
        assert!(!report.warnings.is_empty());

        let norm = parsed.amnezia.normalized_for_runtime();
        assert_eq!(
            norm.i1.as_deref(),
            Some("<b 0x160301><b 0x00000001><r 12>")
        );
        assert_eq!(norm.i2.as_deref(), Some("<b 0xdeadbeef>"));
        assert_eq!(norm.i3.as_deref(), Some("<b 0x48454c4c4f>"));
        assert!(norm.j1.is_none() && norm.itime.is_none());

        // UAPI payload must be accepted directly by awgtun::amnezia::Amnezia3Config
        let uapi = build_uapi_set_payload(&parsed, 0xca6d).unwrap();
        assert!(uapi.contains("i1=<b 0x160301><b 0x00000001><r 12>"));
        assert!(uapi.contains("fwmark=51821"));
        assert!(!uapi.contains("j1="));
        assert!(!uapi.contains("itime="));
    }

    #[test]
    fn test_validation_catches_overlap_and_hpk_padding() {
        let hpk = generate_header_protection_key();
        let bad = parse_wireguard_conf_str(
            &format!(
                "[Interface]\nPrivateKey = RGluZ0RvbmcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nS1 = 16\nS2 = 8\nS3 = 16\nS4 = 16\nH1 = 100-200\nH2 = 150-250\nHeaderProtectionKey = {}\n[Peer]\nPublicKey = UHVibGljS2V5VGVzdAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
                hpk
            ),
            Path::new("bad.conf"),
        )
        .unwrap();
        let report = validate_amnezia_profile(&bad);
        assert!(!report.is_valid());
        assert!(report.errors.iter().any(|e| e.contains("H1") && e.contains("H2")));
        assert!(report.errors.iter().any(|e| e.contains("S2 >= 12")));
    }

    #[test]
    fn test_presets_produce_valid_roundtrippable_configs() {
        let mut p = parse_wireguard_conf_str(
            "[Interface]\nPrivateKey = RGluZ0RvbmcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = UHVibGljS2V5VGVzdAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 0.0.0.0/0\n",
            Path::new("preset.conf"),
        )
        .unwrap();

        for preset in [
            AmneziaPreset::Awg1Basic,
            AmneziaPreset::Awg2Dynamic,
            AmneziaPreset::Awg3_1Stealth,
        ] {
            apply_amnezia_preset(&mut p, preset);
            assert!(validate_amnezia_profile(&p).is_valid());
            let text = serialize_wireguard_conf(&p);
            let reparsed = parse_wireguard_conf_str(&text, Path::new("preset.conf")).unwrap();
            assert_eq!(reparsed.amnezia, p.amnezia);
            let uapi = build_uapi_set_payload(&reparsed, 0xca6d).unwrap();
            assert!(uapi.starts_with("set=1\n"));
        }
    }

    #[test]
    fn test_vpn_uri_encode_decode_roundtrip() {
        let hpk = generate_header_protection_key();
        let inner_conf = format!(
            "[Interface]\nPrivateKey = RGluZ0RvbmcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.8.1.2/32\nDNS = $PRIMARY_DNS, $SECONDARY_DNS\nJc = 5\nJmin = 50\nJmax = 120\nS1 = 20\nS2 = 24\nS3 = 16\nS4 = 16\nH1 = 1000-1999\nH2 = 2000-2999\nH3 = 3000-3999\nH4 = 4000-4999\nHeaderProtectionKey = {}\nRandomTrailers = on\n\n[Peer]\nPublicKey = UHVibGljS2V5VGVzdAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n",
            hpk
        );
        let last_cfg_str = serde_json::json!({
            "port": 51820,
            "mtu": "1380",
            "config": inner_conf,
        })
        .to_string();
        let outer = serde_json::json!({
            "description": "Frankfurt Stealth AWG3",
            "hostName": "203.0.113.10",
            "dns1": "1.1.1.1",
            "dns2": "9.9.9.9",
            "containers": [
                {
                    "container": "amnezia-awg",
                    "awg": {
                        "last_config": last_cfg_str
                    }
                }
            ]
        })
        .to_string();

        let uri = encode_amnezia_vpn_uri(&outer).unwrap();
        assert!(uri.starts_with("vpn://"));

        let decoded = decode_amnezia_vpn_uri(&uri).unwrap();
        assert_eq!(decoded.name, "Frankfurt Stealth AWG3");
        let prof = parse_wireguard_conf_str(&decoded.conf_content, Path::new("imported.conf")).unwrap();
        assert_eq!(prof.name, "Frankfurt Stealth AWG3");
        assert_eq!(prof.dns.as_deref(), Some("1.1.1.1, 9.9.9.9"));
        assert_eq!(prof.detected_protocol(), AmneziaProtocol::AmneziaWg3_1);
        assert_eq!(prof.amnezia.random_trailers, Some(true));
        assert!(validate_amnezia_profile(&prof).is_valid());
    }

    #[test]
    fn test_decode_import_payload_raw_conf_and_proxy_rejection() {
        let raw_awg = r#"```ini
[Interface]
PrivateKey = RGluZ0RvbmcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.8.1.2/32
Jc = 4
Jmin = 40
Jmax = 80
S1 = 20
S2 = 24
H1 = 1000-1999
H2 = 2000-2999
H3 = 3000-3999
H4 = 4000-4999

[Peer]
PublicKey = UHVibGljS2V5VGVzdAAAAAAAAAAAAAAAAAAAAAAAAAA=
Endpoint = ch.vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
```"#;
        let decoded = decode_import_payload(raw_awg).unwrap();
        assert_eq!(decoded.name, "awg-ch.vpn.example.com");
        let parsed = parse_wireguard_conf_str(&decoded.conf_content, Path::new("clip.conf")).unwrap();
        assert_eq!(parsed.detected_protocol(), AmneziaProtocol::AmneziaWg2_0);

        let vless_err = decode_import_payload("vless://uuid@example.com:443?security=reality#test")
            .unwrap_err()
            .to_string();
        assert!(vless_err.contains("VLESS"));

        let awg_uri = "awg://RGluZ0RvbmcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D@198.51.100.5:51820?address=10.8.1.2/32&publickey=UHVibGljS2V5VGVzdAAAAAAAAAAAAAAAAAAAAAAAAAA%3D&jc=4&jmin=40&jmax=80&s1=16&s2=20&s3=16&s4=16#Zurich%20AWG";
        let uri_decoded = decode_import_payload(awg_uri).unwrap();
        assert_eq!(uri_decoded.name, "Zurich AWG");
        let uri_parsed =
            parse_wireguard_conf_str(&uri_decoded.conf_content, Path::new("uri.conf")).unwrap();
        assert_eq!(uri_parsed.detected_protocol(), AmneziaProtocol::AmneziaWg2_0);
        assert_eq!(uri_parsed.endpoint.as_deref(), Some("198.51.100.5:51820"));
    }

    fn extract_amnezia_uapi_lines(full_uapi: &str) -> String {
        const AWG_KEYS: &[&str] = &[
            "jc",
            "jmin",
            "jmax",
            "s1",
            "s2",
            "s3",
            "s4",
            "h1",
            "h2",
            "h3",
            "h4",
            "i1",
            "i2",
            "i3",
            "i4",
            "i5",
            "header_protection_key",
            "content_padding_addition",
            "rekey_after_time",
            "rekey_timeout",
            "reject_after_time",
            "keepalive_timeout",
            "max_handshake_attempts",
            "random_trailers",
            "disable_cookies",
        ];
        let mut out = String::new();
        for line in full_uapi.lines() {
            if let Some((k, _)) = line.split_once('=') {
                if AWG_KEYS.contains(&k) {
                    out.push_str(line);
                    out.push('\n');
                }
            }
        }
        out
    }

    fn make_test_ipv4_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn test_end_to_end_noise_handshake_and_transport_all_versions() {
        use awgtun::amnezia::Amnezia3Config;
        use awgtun::noise::{Tunn, TunnResult};
        use awgtun::x25519;

        let client_secret = x25519::StaticSecret::random();
        let client_pub = x25519::PublicKey::from(&client_secret);
        let server_secret = x25519::StaticSecret::random();
        let server_pub = x25519::PublicKey::from(&server_secret);

        let client_priv_b64 =
            base64::engine::general_purpose::STANDARD.encode(client_secret.to_bytes());
        let server_pub_b64 =
            base64::engine::general_purpose::STANDARD.encode(server_pub.as_bytes());
        let psk_bytes = [0x5au8; 32];
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode(psk_bytes);
        let hpk = generate_header_protection_key();

        let scenarios: &[(&str, String, usize)] = &[
            ("Standard WireGuard", String::new(), 0),
            (
                "AmneziaWG 1.0",
                "Jc = 3\nJmin = 40\nJmax = 90\nS1 = 22\nS2 = 34\nH1 = 1001\nH2 = 2002\nH3 = 3003\nH4 = 4004\n".to_string(),
                3,
            ),
            (
                "AmneziaWG 1.5 + Legacy Beta J1/ITime/<c>",
                "Jc = 2\nJmin = 48\nJmax = 96\nS1 = 18\nS2 = 26\nH1 = 5001\nH2 = 6002\nH3 = 7003\nH4 = 8004\nI1 = <b 0xc00000000108><c><r 16>\nJ2 = 0xdeadbeef\nITime = 10\n".to_string(),
                4, // I1 + translated J2->I2 + 2 Jc packets
            ),
            (
                "AmneziaWG 2.0",
                "Jc = 2\nJmin = 50\nJmax = 100\nS1 = 20\nS2 = 28\nS3 = 16\nS4 = 12\nH1 = 100000-199999\nH2 = 200000-299999\nH3 = 300000-399999\nH4 = 400000-499999\nI1 = <b 0x160301><r 24><t>\n".to_string(),
                3,
            ),
            (
                "AmneziaWG 3.0",
                format!(
                    "Jc = 2\nJmin = 60\nJmax = 120\nS1 = 24\nS2 = 28\nS3 = 16\nS4 = 16\nH1 = 110000-119999\nH2 = 210000-219999\nH3 = 310000-319999\nH4 = 410000-419999\nHeaderProtectionKey = {}\nContentPaddingAddition = 12-48\nRekeyAfterTime = 115-145\nRekeyTimeout = 4-8\nRejectAfterTime = 180-210\nKeepaliveTimeout = 10-20\nMaxHandshakeAttempts = 15-20\n",
                    hpk
                ),
                2,
            ),
            (
                "AmneziaWG 3.1",
                format!(
                    "Jc = 2\nJmin = 64\nJmax = 128\nS1 = 24\nS2 = 32\nS3 = 20\nS4 = 16\nH1 = 510000-519999\nH2 = 610000-619999\nH3 = 710000-719999\nH4 = 810000-819999\nI1 = <b 0xc00000000108><r 8><t><r 32>\nHeaderProtectionKey = {}\nRandomTrailers = on\nDisableCookies = on\n",
                    hpk
                ),
                3,
            ),
        ];

        for (label, extra_iface, expected_pre_packets) in scenarios {
            let conf_text = format!(
                "[Interface]\nPrivateKey = {}\nAddress = 10.8.1.2/32\n{}\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = 127.0.0.1:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
                client_priv_b64, extra_iface, server_pub_b64, psk_b64
            );
            let parsed =
                parse_wireguard_conf_str(&conf_text, Path::new("scenario.conf")).expect(label);
            let uapi = build_uapi_set_payload(&parsed, 0xca6d).expect(label);
            assert!(uapi.contains(&format!("preshared_key={}", hex::encode(psk_bytes))));
            let awg_uapi = extract_amnezia_uapi_lines(&uapi);
            let awg3_cfg = Amnezia3Config::parse(&awg_uapi).expect(label);

            let mut client = Tunn::new_with_amnezia3(
                client_secret.clone(),
                server_pub,
                Some(psk_bytes),
                None,
                1,
                None,
                awg3_cfg.clone(),
            )
            .expect(label);
            let mut server = Tunn::new_with_amnezia3(
                server_secret.clone(),
                client_pub,
                Some(psk_bytes),
                None,
                2,
                None,
                awg3_cfg,
            )
            .expect(label);

            let mut buf_a = vec![0u8; 4096];
            let mut buf_b = vec![0u8; 4096];

            // 1. Client encapsulates an IPv4 packet -> triggers Handshake Initiation + decoy/junk queue
            let ping_pkt = make_test_ipv4_packet([10, 8, 1, 2], [10, 8, 1, 1], b"wiretable-awg");
            let init_wire = match client.encapsulate(&ping_pkt, &mut buf_a) {
                TunnResult::WriteToNetwork(p) => p.to_vec(),
                other => panic!("{}: expected handshake initiation, got {:?}", label, other),
            };

            let mut pre_handshake = Vec::new();
            while let Some(decoy_or_junk) = client.poll_outgoing_packet() {
                pre_handshake.push(decoy_or_junk);
            }
            assert_eq!(
                pre_handshake.len(),
                *expected_pre_packets,
                "{}: unexpected pre-handshake decoy/junk count",
                label
            );

            // Server safely drops decoy/junk packets before receiving real handshake initiation
            for decoy in &pre_handshake {
                let _ = server.decapsulate(None, decoy, &mut buf_b);
            }

            // 2. Server processes Handshake Initiation -> returns Handshake Response
            let resp_wire = match server.decapsulate(None, &init_wire, &mut buf_b) {
                TunnResult::WriteToNetwork(p) => p.to_vec(),
                other => panic!("{}: expected handshake response, got {:?}", label, other),
            };

            // 3. Client processes Handshake Response -> session established!
            let _ = client.decapsulate(None, &resp_wire, &mut buf_a);
            assert!(
                client.time_since_last_handshake().is_some(),
                "{}: client session should be established",
                label
            );

            // 4. Client -> Server encrypted transport packet round-trip
            let data_wire = match client.encapsulate(&ping_pkt, &mut buf_a) {
                TunnResult::WriteToNetwork(p) => p.to_vec(),
                other => panic!("{}: expected encrypted transport packet, got {:?}", label, other),
            };
            match server.decapsulate(None, &data_wire, &mut buf_b) {
                TunnResult::WriteToTunnelV4(inner, src_ip) => {
                    assert_eq!(src_ip, std::net::Ipv4Addr::new(10, 8, 1, 2));
                    assert_eq!(inner, ping_pkt.as_slice(), "{}: payload mismatch", label);
                }
                other => panic!("{}: expected WriteToTunnelV4, got {:?}", label, other),
            }

            // 5. Server -> Client encrypted transport reply round-trip
            let pong_pkt =
                make_test_ipv4_packet([10, 8, 1, 1], [10, 8, 1, 2], b"wiretable-pong-ok");
            let reply_wire = match server.encapsulate(&pong_pkt, &mut buf_b) {
                TunnResult::WriteToNetwork(p) => p.to_vec(),
                other => panic!("{}: expected encrypted reply packet, got {:?}", label, other),
            };
            match client.decapsulate(None, &reply_wire, &mut buf_a) {
                TunnResult::WriteToTunnelV4(inner, src_ip) => {
                    assert_eq!(src_ip, std::net::Ipv4Addr::new(10, 8, 1, 1));
                    assert_eq!(inner, pong_pkt.as_slice(), "{}: reply payload mismatch", label);
                }
                other => panic!("{}: expected reply WriteToTunnelV4, got {:?}", label, other),
            }
        }
    }
}
