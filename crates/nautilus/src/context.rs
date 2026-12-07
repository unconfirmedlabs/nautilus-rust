use std::{
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::{
    AttestationRequest, Attestor, EnclaveIdentity, Intent, IntentMessage, NautilusError,
    NsmAttestor, PublicKeyBytes, SignedResponse, Signer, Timestamp, crypto::sui_address,
    encode_hex, intent_message,
};

/// How often the enclave re-anchors its clock from the Nitro hypervisor's NSM timestamp.
const CLOCK_SYNC_INTERVAL: Duration = Duration::from_secs(60);
/// Minimum drift before calling `clock_settime(CLOCK_REALTIME)` (50 ms).
const SYSTEM_CLOCK_DRIFT_THRESHOLD_MS: u64 = 50;

/// App-facing context passed to business logic.
#[derive(Clone)]
pub struct NautilusContext {
    signer: Arc<dyn Signer>,
    attestor: Arc<dyn Attestor>,
    clock: Arc<Mutex<Option<(Instant, u64)>>>,
}

impl NautilusContext {
    /// Creates a context from a signer and an attestation provider.
    pub fn with_signer(signer: impl Signer, attestor: impl Attestor) -> Self {
        let ctx = Self {
            signer: Arc::new(signer),
            attestor: Arc::new(attestor),
            clock: Arc::new(Mutex::new(None)),
        };
        tracing::info!(
            attestor = ctx.attestor_name(),
            public_key = %ctx.public_key_hex(),
            address = %ctx.sui_address(),
            "nautilus context ready"
        );
        ctx
    }

    /// Creates the production context: opens `/dev/nsm`, generates a per-boot identity mixed with NSM entropy, and fails unless the NSM produces an attestation for it.
    pub fn from_runtime() -> Result<Self, NautilusError> {
        Self::with_entropy_from(NsmAttestor::open()?)
    }

    fn with_entropy_from(attestor: impl Attestor) -> Result<Self, NautilusError> {
        let entropy = Zeroizing::new(attestor.random(32)?);
        let ctx = Self::with_signer(EnclaveIdentity::generate_with_entropy(&entropy), attestor);
        ctx.attestation(None, None)?;
        let _ = ctx.sync_clock();
        tracing::info!("attestation self-check passed");
        Ok(ctx)
    }

    /// Creates a local development context with a public deterministic identity and fake attestation.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn development() -> Self {
        tracing::warn!(
            "development context: the signing key is public and fake attestation must never be deployed"
        );
        Self::with_signer(
            EnclaveIdentity::from_seed([42u8; 32]),
            crate::testing::FakeAttestor::default(),
        )
    }

    /// Returns the name of the configured attestation provider.
    pub fn attestor_name(&self) -> &'static str {
        self.attestor.name()
    }

    /// Returns the public key bytes.
    pub fn public_key(&self) -> PublicKeyBytes {
        self.signer.public_key()
    }

    /// Returns the public key as hex.
    pub fn public_key_hex(&self) -> String {
        encode_hex(self.public_key())
    }

    /// Returns the Sui address.
    pub fn sui_address(&self) -> String {
        sui_address(&self.public_key())
    }

    /// Signs `payload` as an intent message stamped with [`Self::now`] and moves it into the response.
    pub fn sign_intent<T: Serialize>(
        &self,
        intent: impl Into<Intent>,
        payload: T,
    ) -> Result<SignedResponse<T>, NautilusError> {
        let now = self.now()?;
        self.sign_message(intent.into(), now.as_ms(), payload)
    }

    /// Re-anchors this context's clock from the attestor's hardware UTC clock (e.g. AWS Nitro NSM)
    /// and best-effort syncs the kernel's `CLOCK_REALTIME` when drifted by at least 50 ms.
    /// Returns `Ok(Some(utc_ms))` when backed by a hardware clock, or `Ok(None)` otherwise.
    pub fn sync_clock(&self) -> Result<Option<u64>, NautilusError> {
        let Some(nsm_ms) = self.attestor.timestamp_ms()? else {
            return Ok(None);
        };
        let now = Instant::now();
        {
            let mut guard = self.clock.lock().unwrap_or_else(PoisonError::into_inner);
            *guard = Some((now, nsm_ms));
        }
        match nautilus_nsm::sync_system_clock(nsm_ms, SYSTEM_CLOCK_DRIFT_THRESHOLD_MS) {
            Ok(Some(drift_ms)) => {
                tracing::info!(drift_ms, nsm_ms, "synced enclave CLOCK_REALTIME from NSM");
            }
            Ok(None) => {}
            Err(error) => {
                tracing::debug!(%error, "could not adjust CLOCK_REALTIME from NSM");
            }
        }
        Ok(Some(nsm_ms))
    }

    /// Reads the clock once, for [`Self::sign_intent_stamped`]: several intents signed with the
    /// same [`Timestamp`] carry the same `timestamp_ms`.
    ///
    /// When the attestor exposes a hypervisor-synced hardware clock (AWS Nitro NSM), time is
    /// anchored to `/dev/nsm` (re-synced every 60 seconds) rather than trusting the enclave's
    /// un-slewed TSC crystal, preventing multi-second drift over long enclave uptimes.
    pub fn now(&self) -> Result<Timestamp, NautilusError> {
        let cached = {
            let guard = self.clock.lock().unwrap_or_else(PoisonError::into_inner);
            *guard
        };
        if let Some((anchor, base_ms)) = cached
            && anchor.elapsed() < CLOCK_SYNC_INTERVAL
        {
            let elapsed_ms = u64::try_from(anchor.elapsed().as_millis()).unwrap_or(u64::MAX);
            return Ok(Timestamp::from_calibrated_ms(
                base_ms.saturating_add(elapsed_ms),
            ));
        }
        match self.sync_clock() {
            Ok(Some(nsm_ms)) => Ok(Timestamp::from_calibrated_ms(nsm_ms)),
            Ok(None) => Timestamp::now(),
            Err(_) => {
                if let Some((anchor, base_ms)) = cached {
                    let elapsed_ms =
                        u64::try_from(anchor.elapsed().as_millis()).unwrap_or(u64::MAX);
                    Ok(Timestamp::from_calibrated_ms(
                        base_ms.saturating_add(elapsed_ms),
                    ))
                } else {
                    Timestamp::now()
                }
            }
        }
    }

    /// Signs `payload` as an intent message stamped with `timestamp`, a reading of the clock
    /// ([`Self::now`]) shared with the other intents of the same answer.
    pub fn sign_intent_stamped<T: Serialize>(
        &self,
        intent: impl Into<Intent>,
        timestamp: Timestamp,
        payload: T,
    ) -> Result<SignedResponse<T>, NautilusError> {
        self.sign_message(intent.into(), timestamp.as_ms(), payload)
    }

    /// Signs `payload` as an intent message with a fixed timestamp.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn sign_intent_at<T: Serialize>(
        &self,
        intent: impl Into<Intent>,
        timestamp_ms: u64,
        payload: T,
    ) -> Result<SignedResponse<T>, NautilusError> {
        self.sign_message(intent.into(), timestamp_ms, payload)
    }

    fn sign_message<T: Serialize>(
        &self,
        intent: Intent,
        timestamp_ms: u64,
        payload: T,
    ) -> Result<SignedResponse<T>, NautilusError> {
        let message = intent_message(intent, timestamp_ms, &payload)?;
        Ok(SignedResponse {
            signature: encode_hex(self.signer.sign(&message)?),
            response: IntentMessage {
                intent,
                timestamp_ms,
                data: payload,
            },
        })
    }

    /// Requests an attestation document bound to this context's public key after validating its bounds; blocks on the attestor.
    pub fn attestation(
        &self,
        nonce: Option<Vec<u8>>,
        user_data: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, NautilusError> {
        let mut request = AttestationRequest::new(self.public_key());
        request.nonce = nonce;
        request.user_data = user_data;
        request.validate()?;
        Ok(self.attestor.attest(request)?)
    }

    /// Returns randomness from the configured attestation provider; blocks on the attestor.
    pub fn random(&self, len: usize) -> Result<Vec<u8>, NautilusError> {
        Ok(self.attestor.random(len)?)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use nautilus_nsm::{DEVICE_PATH, Nsm};

    use crate::{AttestationError, EnclaveIdentity, testing::FakeAttestor};

    use super::*;

    #[test]
    fn missing_nsm_device_is_unavailable() {
        let error = Nsm::open_path("/no/such/nsm")
            .map(NsmAttestor::new)
            .map_err(AttestationError::from)
            .unwrap_err();
        assert!(matches!(error, AttestationError::Unavailable(_)));
    }

    #[test]
    fn from_runtime_fails_without_nsm_device() {
        if Path::new(DEVICE_PATH).exists() {
            return;
        }
        let error = NautilusContext::from_runtime().err().unwrap();
        assert!(matches!(
            error,
            NautilusError::Attestation(AttestationError::Unavailable(_))
        ));
    }

    #[test]
    fn entropy_identity_differs_per_boot() {
        let a = NautilusContext::with_entropy_from(FakeAttestor::default()).unwrap();
        let b = NautilusContext::with_entropy_from(FakeAttestor::default()).unwrap();
        assert_eq!(a.attestor_name(), "fake");
        assert_ne!(a.public_key(), b.public_key());
    }

    #[test]
    fn boot_fails_when_attestation_fails() {
        struct RandomOnly;

        impl Attestor for RandomOnly {
            fn name(&self) -> &'static str {
                "random-only"
            }

            fn attest(&self, _request: AttestationRequest) -> Result<Vec<u8>, AttestationError> {
                Err(AttestationError::Backend("attestation rejected".to_owned()))
            }

            fn random(&self, len: usize) -> Result<Vec<u8>, AttestationError> {
                Ok(vec![1; len])
            }
        }

        let error = NautilusContext::with_entropy_from(RandomOnly)
            .err()
            .unwrap();
        assert!(matches!(
            error,
            NautilusError::Attestation(AttestationError::Backend(_))
        ));
    }

    #[test]
    fn boot_self_check_attests_the_new_key() {
        let fake = FakeAttestor::default();
        let ctx = NautilusContext::with_entropy_from(fake.clone()).unwrap();
        let requests = fake.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].public_key, ctx.public_key().to_vec());
        assert_eq!(requests[0].nonce, None);
    }

    #[test]
    fn development_uses_fake_attestor() {
        assert_eq!(NautilusContext::development().attestor_name(), "fake");
    }

    #[test]
    fn attestation_binds_context_public_key() {
        let fake = FakeAttestor::default();
        let ctx = NautilusContext::with_signer(EnclaveIdentity::from_seed([3u8; 32]), fake.clone());
        let nonce = vec![1, 2, 3];

        let doc = ctx.attestation(Some(nonce.clone()), None).unwrap();
        assert!(!doc.is_empty());

        let requests = fake.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].public_key, ctx.public_key().to_vec());
        assert_eq!(requests[0].nonce, Some(nonce));
    }

    #[test]
    fn attestation_rejects_oversized_nonce_before_attestor() {
        let fake = FakeAttestor::default();
        let ctx = NautilusContext::with_signer(EnclaveIdentity::from_seed([3u8; 32]), fake.clone());

        let error = ctx.attestation(Some(vec![0; 513]), None).unwrap_err();
        assert!(matches!(
            error,
            NautilusError::Attestation(AttestationError::InvalidRequest(_))
        ));
        assert!(fake.requests().is_empty());
    }

    #[test]
    fn random_comes_from_attestor() {
        let fake = FakeAttestor::with_random_byte(0xab);
        let ctx = NautilusContext::with_signer(EnclaveIdentity::from_seed([4u8; 32]), fake);
        assert_eq!(ctx.random(4).unwrap(), vec![0xab; 4]);
    }

    #[test]
    fn now_uses_attestor_hardware_clock_and_caches_within_interval() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ClockAttestor {
            ts_ms: u64,
            reads: Arc<AtomicUsize>,
        }

        impl Attestor for ClockAttestor {
            fn name(&self) -> &'static str {
                "clock"
            }

            fn attest(&self, _request: AttestationRequest) -> Result<Vec<u8>, AttestationError> {
                Ok(vec![1])
            }

            fn random(&self, len: usize) -> Result<Vec<u8>, AttestationError> {
                Ok(vec![2; len])
            }

            fn timestamp_ms(&self) -> Result<Option<u64>, AttestationError> {
                self.reads.fetch_add(1, Ordering::Relaxed);
                Ok(Some(self.ts_ms))
            }
        }

        let reads = Arc::new(AtomicUsize::new(0));
        let hypervisor_ms = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
            + 20;
        let ctx = NautilusContext::with_signer(
            EnclaveIdentity::from_seed([9u8; 32]),
            ClockAttestor {
                ts_ms: hypervisor_ms,
                reads: Arc::clone(&reads),
            },
        );

        let first = ctx.now().unwrap().as_ms();
        let second = ctx.now().unwrap().as_ms();
        assert!(first >= hypervisor_ms);
        assert!(second >= first);
        assert_eq!(reads.load(Ordering::Relaxed), 1);
    }
}
