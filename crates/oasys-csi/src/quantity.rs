//! Conversion des `Quantity` Kubernetes de stockage en octets.

use crate::{CsiError, error::Result};

/// `10Gi`, `500M`, `1e9`, `1073741824` → octets (arrondi à l'entier supérieur).
pub fn to_bytes(quantity: &str) -> Result<u64> {
    let raw = quantity.trim();
    let split = raw
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '+' || c == '-'))
        .unwrap_or(raw.len());
    let (number, suffix) = raw.split_at(split);
    let invalid = || CsiError::InvalidArgument(format!("quantité invalide : {quantity}"));
    let value: f64 = number.parse().map_err(|_| invalid())?;
    let factor: f64 = match suffix {
        "" => 1.0,
        "Ki" => 1024.0,
        "Mi" => 1024f64.powi(2),
        "Gi" => 1024f64.powi(3),
        "Ti" => 1024f64.powi(4),
        "Pi" => 1024f64.powi(5),
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        "P" => 1e15,
        exponent if exponent.starts_with(['e', 'E']) => {
            let power: i32 = exponent[1..].parse().map_err(|_| invalid())?;
            10f64.powi(power)
        }
        _ => return Err(invalid()),
    };
    let bytes = (value * factor).ceil();
    if !(0.0..=u64::MAX as f64).contains(&bytes) {
        return Err(invalid());
    }
    Ok(bytes as u64)
}

/// Octets → quantité binaire canonique (`Gi`/`Mi`/`Ki` quand la division est exacte).
pub fn from_bytes(bytes: u64) -> String {
    for (suffix, factor) in [
        ("Ti", 1u64 << 40),
        ("Gi", 1 << 30),
        ("Mi", 1 << 20),
        ("Ki", 1 << 10),
    ] {
        if bytes >= factor && bytes.is_multiple_of(factor) {
            return format!("{}{suffix}", bytes / factor);
        }
    }
    bytes.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_binary_decimal_and_exponent_suffixes() {
        assert_eq!(to_bytes("10Gi").expect("Gi"), 10 << 30);
        assert_eq!(to_bytes("500M").expect("M"), 500_000_000);
        assert_eq!(to_bytes("1e3").expect("e"), 1000);
        assert_eq!(to_bytes("1.5Ki").expect("frac"), 1536);
        assert_eq!(to_bytes("42").expect("plain"), 42);
        assert!(to_bytes("10GB").is_err());
        assert!(to_bytes("-1Gi").is_err());
    }

    #[test]
    fn formats_round_binary_quantities() {
        assert_eq!(from_bytes(10 << 30), "10Gi");
        assert_eq!(from_bytes(1536), "1536");
        assert_eq!(from_bytes(3 << 20), "3Mi");
    }
}
