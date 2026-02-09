pub(crate) fn reciprocal(divisor: u32) -> u64 {
    assert_ne!(divisor, 0, "divisor must not be zero");

    let divisor_u64 = u64::from(divisor);
    let q = (1u64 << 63) / divisor_u64;
    let r = (1u64 << 63) % divisor_u64;
    let shift = u64::from(u32::BITS - divisor.leading_zeros());

    (q << shift) + ((r << shift) / divisor_u64)
}

pub(crate) fn reciprocal_fast(divisor: u32) -> u64 {
    reciprocal(divisor)
}

#[cfg(test)]
mod tests {
    use super::{reciprocal, reciprocal_fast};

    #[test]
    fn reciprocal_matches_upstream_reference_values() {
        let cases = [
            (3, 12297829382473034410u64),
            (13, 11351842506898185609),
            (33, 17887751829051686415),
            (65537, 18446462603027742720),
            (15_000_001, 10316166306300415204),
            (3_845_182_035, 10302264209224146340),
            (u32::MAX, 9223372039002259456),
        ];

        for (divisor, expected) in cases {
            assert_eq!(reciprocal(divisor), expected);
            assert_eq!(reciprocal_fast(divisor), expected);
        }
    }
}
