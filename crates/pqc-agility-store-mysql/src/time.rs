//! UTC `DATETIME(6)` values computed in the application, so no session time zone is involved:
//! one [`UtcMicros`] reading gives both a `*_datetime` and its `*_datetime_epoch` (microseconds).

pub(crate) use pqc_agility_core::time::UtcMicros;

/// The system clock now.
pub(crate) fn now() -> UtcMicros {
    UtcMicros::now()
}
