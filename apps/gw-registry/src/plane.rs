use auth::VerificationFreshness;

pub(crate) fn freshness(sensitive: bool) -> VerificationFreshness {
    if sensitive {
        VerificationFreshness::LiveControlPlane
    } else {
        VerificationFreshness::CachedDataPlane
    }
}
