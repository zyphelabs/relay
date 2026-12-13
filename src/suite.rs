//! Library-owned registry of cryptographic suites.
//!
//! A *suite id* is the `u32` stored in the `context_version` field of every `ZP`
//! KEM header. The library, not the caller, decides what each id means and
//! whether it may still be used. Production code uses [`SuiteRegistry::builtin`].
//!
//! Every suite currently uses the same pinned primitives (the engine supports
//! nothing else): the `SYSTEM_PARAMS` BGVrns KEM and the XChaCha20-Poly1305 DEM.
//! What a registry can vary is therefore only *which ids exist* and *their status*.

use std::borrow::Cow;

use crate::error::PreCoreError;

/// Suite id of the built-in suite: pinned `SYSTEM_PARAMS` BGVrns KEM + XChaCha20-Poly1305 DEM.
pub const DEFAULT_SUITE_ID: u32 = 1;

/// Lifecycle status of a suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuiteStatus {
    /// Every operation is allowed.
    Active,
    /// Fresh encryption is refused. Decryption, re-encryption hops, rekey
    /// generation and key generation keep working so existing data and grants
    /// stay usable during a migration.
    DecryptOnly,
    /// Every operation is refused.
    Retired,
}

impl SuiteStatus {
    /// Whether new ciphertexts may be produced under a suite with this status.
    pub fn allows_fresh_encryption(self) -> bool {
        matches!(self, SuiteStatus::Active)
    }

    /// Whether existing ciphertexts, keys and grants of this suite may be used.
    pub fn allows_existing_data(self) -> bool {
        !matches!(self, SuiteStatus::Retired)
    }
}

/// One registry entry: a suite id and its status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Suite {
    id: u32,
    status: SuiteStatus,
}

impl Suite {
    /// The suite id written to (and read from) the KEM header.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The suite's lifecycle status.
    pub fn status(&self) -> SuiteStatus {
        self.status
    }

    /// Fail unless fresh encryption is allowed.
    pub(crate) fn ensure_fresh_encryption(&self) -> Result<(), PreCoreError> {
        match self.status {
            SuiteStatus::Active => Ok(()),
            SuiteStatus::DecryptOnly => Err(PreCoreError::SuiteDecryptOnly(self.id)),
            SuiteStatus::Retired => Err(PreCoreError::SuiteRetired(self.id)),
        }
    }

    /// Fail if the suite is retired (decryption, hops, rekey and key generation).
    pub(crate) fn ensure_usable(&self) -> Result<(), PreCoreError> {
        if self.status.allows_existing_data() {
            Ok(())
        } else {
            Err(PreCoreError::SuiteRetired(self.id))
        }
    }
}

static BUILTIN_SUITES: [Suite; 1] = [Suite { id: DEFAULT_SUITE_ID, status: SuiteStatus::Active }];

/// Set of known suites, sorted by id with no duplicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteRegistry {
    suites: Cow<'static, [Suite]>,
}

impl Default for SuiteRegistry {
    fn default() -> Self {
        Self::builtin()
    }
}

impl SuiteRegistry {
    /// The production registry owned by this library version.
    ///
    /// Contents: suite [`DEFAULT_SUITE_ID`] (`1`) = pinned `SYSTEM_PARAMS` BGVrns
    /// KEM + XChaCha20-Poly1305 DEM, [`SuiteStatus::Active`].
    pub fn builtin() -> Self {
        SuiteRegistry { suites: Cow::Borrowed(&BUILTIN_SUITES) }
    }

    /// **NOT FOR PRODUCTION USE.** Build a custom registry for tests and
    /// migration rehearsals.
    ///
    /// Only ids and statuses can be chosen: every entry uses the same pinned
    /// `SYSTEM_PARAMS` BGVrns KEM and XChaCha20-Poly1305 DEM as suite 1, because
    /// the engine supports nothing else. Ciphertexts written under an id that
    /// is not in [`SuiteRegistry::builtin`] cannot be read by a production
    /// deployment. Duplicate ids are rejected with [`PreCoreError::DuplicateSuite`].
    pub fn for_testing(entries: impl IntoIterator<Item = (u32, SuiteStatus)>) -> Result<Self, PreCoreError> {
        let mut suites: Vec<Suite> = entries.into_iter().map(|(id, status)| Suite { id, status }).collect();
        suites.sort_by_key(|s| s.id);
        if let Some(dup) = suites.windows(2).find(|w| w[0].id == w[1].id) {
            return Err(PreCoreError::DuplicateSuite(dup[0].id));
        }
        Ok(SuiteRegistry { suites: Cow::Owned(suites) })
    }

    /// All entries, sorted by id.
    pub fn suites(&self) -> &[Suite] {
        &self.suites
    }

    /// Look up a suite without checking its status.
    pub fn get(&self, suite_id: u32) -> Option<Suite> {
        self.suites
            .binary_search_by_key(&suite_id, |s| s.id)
            .ok()
            .map(|i| self.suites[i])
    }

    /// Look up a suite that may be loaded: fails with
    /// [`PreCoreError::UnknownSuite`] or [`PreCoreError::SuiteRetired`].
    pub fn resolve(&self, suite_id: u32) -> Result<Suite, PreCoreError> {
        let suite = self.get(suite_id).ok_or(PreCoreError::UnknownSuite(suite_id))?;
        suite.ensure_usable()?;
        Ok(suite)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_has_exactly_suite_one_active() {
        let reg = SuiteRegistry::builtin();
        assert_eq!(reg.suites().len(), 1);
        let s = reg.resolve(DEFAULT_SUITE_ID).unwrap();
        assert_eq!((s.id(), s.status()), (1, SuiteStatus::Active));
        assert_eq!(SuiteRegistry::default(), reg);
    }

    #[test]
    fn resolve_distinguishes_unknown_and_retired() {
        assert!(matches!(SuiteRegistry::builtin().resolve(2), Err(PreCoreError::UnknownSuite(2))));
        assert!(matches!(SuiteRegistry::builtin().resolve(0), Err(PreCoreError::UnknownSuite(0))));
        let reg = SuiteRegistry::for_testing([(1, SuiteStatus::Retired), (9, SuiteStatus::DecryptOnly)]).unwrap();
        assert!(matches!(reg.resolve(1), Err(PreCoreError::SuiteRetired(1))));
        assert_eq!(reg.get(1).unwrap().status(), SuiteStatus::Retired);
        assert_eq!(reg.resolve(9).unwrap().status(), SuiteStatus::DecryptOnly);
    }

    #[test]
    fn status_rules() {
        let s = |status| Suite { id: 4, status };
        assert!(s(SuiteStatus::Active).ensure_fresh_encryption().is_ok());
        assert!(matches!(
            s(SuiteStatus::DecryptOnly).ensure_fresh_encryption(),
            Err(PreCoreError::SuiteDecryptOnly(4))
        ));
        assert!(s(SuiteStatus::DecryptOnly).ensure_usable().is_ok());
        assert!(matches!(s(SuiteStatus::Retired).ensure_fresh_encryption(), Err(PreCoreError::SuiteRetired(4))));
        assert!(matches!(s(SuiteStatus::Retired).ensure_usable(), Err(PreCoreError::SuiteRetired(4))));
    }

    #[test]
    fn for_testing_sorts_and_rejects_duplicates() {
        let reg = SuiteRegistry::for_testing([(7, SuiteStatus::Active), (1, SuiteStatus::DecryptOnly)]).unwrap();
        assert_eq!(reg.suites().iter().map(Suite::id).collect::<Vec<_>>(), [1, 7]);
        assert!(matches!(
            SuiteRegistry::for_testing([(3, SuiteStatus::Active), (3, SuiteStatus::Retired)]),
            Err(PreCoreError::DuplicateSuite(3))
        ));
    }
}
