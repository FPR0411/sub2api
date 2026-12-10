use thiserror::Error;

#[derive(Clone, Debug, Default)]
pub struct BillingCommand {
    pub request_id: String,
    pub api_key_id: i64,
    pub request_fingerprint: String,
    pub request_payload_hash: String,
    pub user_id: i64,
    pub account_id: i64,
    pub subscription_id: Option<i64>,
    pub account_type: String,
    pub model: String,
    pub service_tier: String,
    pub reasoning_effort: String,
    pub billing_type: i8,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_creation_tokens: i64,
    pub cache_read_tokens: i64,
    pub image_count: i64,
    pub media_type: String,
    pub balance_cost: f64,
    pub subscription_cost: f64,
    pub api_key_quota_cost: f64,
    pub api_key_rate_limit_cost: f64,
    pub account_quota_cost: f64,
    pub account_quota_has_daily_limit: bool,
    pub account_quota_has_weekly_limit: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedBilling {
    pub request_id: String,
    pub api_key_id: i64,
    pub user_id: i64,
    pub account_id: i64,
    pub subscription_id: Option<i64>,
    pub fingerprint: String,
    pub balance_cost: String,
    pub subscription_cost: String,
    pub api_key_quota_cost: String,
    pub api_key_rate_limit_cost: String,
    pub account_quota_cost: String,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BillingError {
    #[error("usage billing request_id is required")]
    RequestIdRequired,
    #[error("billing contains an invalid entity id or counter")]
    InvalidIdentityOrCounter,
    #[error("billing text exceeds its bound or contains a null character")]
    InvalidText,
    #[error("billing amount must be finite, nonnegative and fit NUMERIC(20,8)")]
    InvalidAmount,
}

impl BillingCommand {
    /// Hash the original floating-point values before decimal quantization, as in
    /// v0.2.28. Extra validation deliberately fails closed on invalid DB inputs.
    pub fn normalize(&self) -> Result<NormalizedBilling, BillingError> {
        let request_id = go_trim(&self.request_id);
        if request_id.is_empty() {
            return Err(BillingError::RequestIdRequired);
        }
        if [self.user_id, self.api_key_id, self.account_id]
            .iter()
            .any(|id| *id <= 0)
            || self.subscription_id.is_some_and(|id| id <= 0)
            || [
                self.input_tokens,
                self.output_tokens,
                self.cache_creation_tokens,
                self.cache_read_tokens,
                self.image_count,
            ]
            .iter()
            .any(|n| !(0..=i64::from(i32::MAX)).contains(n))
        {
            return Err(BillingError::InvalidIdentityOrCounter);
        }
        let texts = [
            &self.request_id,
            &self.request_fingerprint,
            &self.request_payload_hash,
            &self.account_type,
            &self.model,
            &self.service_tier,
            &self.reasoning_effort,
            &self.media_type,
        ];
        if texts
            .iter()
            .any(|text| text.len() > 1024 || text.contains('\0'))
            || request_id.chars().count() > 255
            || self.request_fingerprint.chars().count() > 64
        {
            return Err(BillingError::InvalidText);
        }
        let costs = [
            self.balance_cost,
            self.subscription_cost,
            self.api_key_quota_cost,
            self.api_key_rate_limit_cost,
            self.account_quota_cost,
        ];
        let [
            balance_cost,
            subscription_cost,
            api_key_quota_cost,
            api_key_rate_limit_cost,
            account_quota_cost,
        ] = costs.map(quantize);
        // Validation above bounds fingerprint allocation to a few KiB.
        let fingerprint = if go_trim(&self.request_fingerprint).is_empty() {
            use sha2::{Digest, Sha256};
            let mut raw = format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{:.10}|{:.10}|{:.10}|{:.10}|{:.10}",
                self.user_id,
                self.account_id,
                self.api_key_id,
                go_trim(&self.account_type),
                go_trim(&self.model),
                go_trim(&self.service_tier),
                go_trim(&self.reasoning_effort),
                self.billing_type,
                self.input_tokens,
                self.output_tokens,
                self.cache_creation_tokens,
                self.cache_read_tokens,
                self.image_count,
                go_trim(&self.media_type),
                self.subscription_id.unwrap_or(0),
                self.balance_cost,
                self.subscription_cost,
                self.api_key_quota_cost,
                self.api_key_rate_limit_cost,
                self.account_quota_cost
            );
            let payload = go_trim(&self.request_payload_hash);
            if !payload.is_empty() {
                raw.push('|');
                raw.push_str(payload);
            }
            format!("{:x}", Sha256::digest(raw.as_bytes()))
        } else {
            self.request_fingerprint.clone()
        };
        Ok(NormalizedBilling {
            request_id: request_id.to_owned(),
            api_key_id: self.api_key_id,
            user_id: self.user_id,
            account_id: self.account_id,
            subscription_id: self.subscription_id,
            fingerprint,
            balance_cost: balance_cost?,
            subscription_cost: subscription_cost?,
            api_key_quota_cost: api_key_quota_cost?,
            api_key_rate_limit_cost: api_key_rate_limit_cost?,
            account_quota_cost: account_quota_cost?,
        })
    }
}

/// Stable Go unicode.IsSpace set; neither U+001C, U+200B nor BOM is whitespace.
fn go_trim(value: &str) -> &str {
    value.trim_matches(|c: char| {
        matches!(c, '\u{9}'..='\u{d}' | ' ' | '\u{85}' | '\u{a0}' |
        '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' |
        '\u{205f}' | '\u{3000}')
    })
}

fn quantize(value: f64) -> Result<String, BillingError> {
    if !value.is_finite() || !(0.0..1_000_000_000_000.0).contains(&value) {
        return Err(BillingError::InvalidAmount);
    }
    // Convert the shortest decimal representation, not value * 1e8 (which can
    // introduce a second binary rounding). Same decimal input as NewFromFloat.
    let text = value.abs().to_string();
    let (mantissa, exponent) = text
        .split_once(['e', 'E'])
        .map_or(Ok((text.as_str(), 0)), |(m, e)| {
            e.parse::<i32>().map(|e| (m, e))
        })
        .map_err(|_| BillingError::InvalidAmount)?;
    let fraction = mantissa.split_once('.').map_or(0, |(_, f)| f.len()) as i32;
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let coefficient = digits
        .parse::<u128>()
        .map_err(|_| BillingError::InvalidAmount)?;
    let power = 8 + exponent - fraction;
    let scaled = if power >= 0 {
        coefficient
            .checked_mul(
                10u128
                    .checked_pow(power as u32)
                    .ok_or(BillingError::InvalidAmount)?,
            )
            .ok_or(BillingError::InvalidAmount)?
    } else if power < -38 {
        0
    } else {
        let divisor = 10u128.pow((-power) as u32);
        coefficient / divisor + u128::from(coefficient % divisor >= divisor / 2)
    };
    if scaled >= 100_000_000_000_000_000_000u128 {
        return Err(BillingError::InvalidAmount);
    }
    Ok(format!(
        "{}.{:08}",
        scaled / 100_000_000,
        scaled % 100_000_000
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn golden_command() -> BillingCommand {
        BillingCommand {
            request_id: "  request-42  ".into(),
            api_key_id: 17,
            user_id: 42,
            account_id: 9,
            account_type: " claude ".into(),
            model: " claude-sonnet-4 ".into(),
            service_tier: "priority".into(),
            reasoning_effort: " high ".into(),
            billing_type: 0,
            input_tokens: 10,
            output_tokens: 5,
            cache_creation_tokens: 2,
            cache_read_tokens: 3,
            image_count: 1,
            media_type: " image ".into(),
            request_payload_hash: "a".repeat(64),
            balance_cost: 0.000078125,
            subscription_cost: 2.500000005,
            api_key_quota_cost: 0.000078125,
            api_key_rate_limit_cost: 0.000078125,
            account_quota_cost: 0.000078125,
            ..BillingCommand::default()
        }
    }

    #[test]
    fn original_go_golden_fingerprint_and_eight_decimal_costs_are_preserved() {
        let actual = golden_command().normalize().unwrap();
        assert_eq!(
            actual.fingerprint,
            "f1bc5e23c11f2b054ffab56ad25958b8137babc4023ba6afd42e374415fe27db"
        );
        assert_eq!(actual.balance_cost, "0.00007813");
        assert_eq!(actual.subscription_cost, "2.50000001");
        assert_eq!(actual.api_key_quota_cost, "0.00007813");
        assert_eq!(actual.api_key_rate_limit_cost, "0.00007813");
        assert_eq!(actual.account_quota_cost, "0.00007813");
        assert_eq!(actual.request_id, "request-42");
    }

    #[test]
    fn money_boundaries_nonfinite_values_and_invalid_entities_are_rejected() {
        for value in [-1.0, f64::NAN, f64::INFINITY, 1_000_000_000_000.0] {
            let mut command = golden_command();
            command.balance_cost = value;
            assert!(command.normalize().is_err(), "must reject amount {value}");
        }
        for count in [-1, i64::from(i32::MAX) + 1] {
            let mut command = golden_command();
            command.input_tokens = count;
            assert!(command.normalize().is_err());
        }
        let mut command = golden_command();
        command.user_id = 0;
        assert!(command.normalize().is_err());
    }

    #[test]
    fn tiny_zero_and_half_decimal_amounts_round_without_binary_multiplication() {
        for (input, expected) in [
            (0.0, "0.00000000"),
            (-0.0, "0.00000000"),
            (f64::from_bits(1), "0.00000000"),
            (0.000000005, "0.00000001"),
            (0.000000004999999, "0.00000000"),
            (1e-7, "0.00000010"),
            (999_999_999_999.999_9, "999999999999.99990000"),
        ] {
            let mut command = golden_command();
            command.balance_cost = input;
            assert_eq!(command.normalize().unwrap().balance_cost, expected);
        }
    }

    #[test]
    fn original_costs_not_quantized_costs_define_the_fingerprint() {
        let mut before = golden_command();
        let mut after = before.clone();
        after.balance_cost = 0.00007813;
        assert_ne!(
            before.normalize().unwrap().fingerprint,
            after.normalize().unwrap().fingerprint
        );
        before.request_fingerprint = " provided-fingerprint ".into();
        assert_eq!(
            before.normalize().unwrap().fingerprint,
            " provided-fingerprint "
        );
    }

    #[test]
    fn unicode_trim_and_postgres_string_boundaries_do_not_change_identity() {
        let mut command = golden_command();
        command.request_id = "\u{a0}\u{2003}request\u{3000}".into();
        assert_eq!(command.normalize().unwrap().request_id, "request");
        command.request_id = "\u{1c}request\u{200b}".into();
        assert_eq!(command.normalize().unwrap().request_id, command.request_id);
        command.request_id = "界".repeat(255);
        assert!(command.normalize().is_ok());
        command.request_id.push('界');
        assert!(command.normalize().is_err());
        command.request_id = "request\0injection".into();
        assert!(command.normalize().is_err());
    }

    #[test]
    fn request_id_must_be_non_empty_after_go_compatible_trim() {
        let command = BillingCommand {
            request_id: " \t\n".into(),
            ..BillingCommand::default()
        };
        assert_eq!(command.normalize(), Err(BillingError::RequestIdRequired));
    }
}
