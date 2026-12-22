//! Post-quantum hybrid signatures (`hybrid_ed25519_mldsa65`):
//! combines Ed25519 (classical) with NIST FIPS 204 ML-DSA-65 (post-quantum).
//!
//! Compiles under `#![no_std]` + `alloc` for both Linux hosts and chaOS PVH targets.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::{
    Signature as EdSig, Signer, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqSigner, Verifier as PqVerifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ALG_HYBRID_ED25519_MLDSA65: &str = "hybrid_ed25519_mldsa65";

/// Ephemeral API authentication only; durable evidence always uses both legs.
pub fn worker_request_signing_bytes(
    method: &str,
    path: &str,
    timestamp: i64,
    nonce: &str,
    body_sha256: &str,
) -> Vec<u8> {
    format!("calcum-worker-req-v1\n{method}\n{path}\n{timestamp}\n{nonce}\n{body_sha256}")
        .into_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    UnsupportedAlgorithm,
    InvalidKeyLength,
    InvalidSignatureLength,
    InvalidHex,
    VerificationFailed,
    SigningFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HybridPublicKey {
    pub key_alg: String,
    pub ed25519_pk_hex: String,
    pub mldsa65_pk_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HybridSignature {
    pub sig_alg: String,
    pub ed25519_sig_hex: String,
    pub mldsa65_sig_hex: String,
}

pub struct HybridKeypair {
    ed_sk: EdSigningKey,
    pq_sk: ml_dsa_65::PrivateKey,
    pq_pk: ml_dsa_65::PublicKey,
}

impl HybridKeypair {
    /// Deterministic construction from two independent 32-byte seeds (caller provides CSPRNG entropy).
    pub fn from_seeds(ed_seed: [u8; 32], pq_seed: [u8; 32]) -> Self {
        let ed_sk = EdSigningKey::from_bytes(&ed_seed);
        let (pq_pk, pq_sk) = ml_dsa_65::KG::keygen_from_seed(&pq_seed);
        Self {
            ed_sk,
            pq_sk,
            pq_pk,
        }
    }

    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            key_alg: String::from(ALG_HYBRID_ED25519_MLDSA65),
            ed25519_pk_hex: hex::encode(self.ed_sk.verifying_key().to_bytes()),
            mldsa65_pk_hex: hex::encode(self.pq_pk.clone().into_bytes()),
        }
    }

    pub fn sign_worker_request(
        &self,
        method: &str,
        path: &str,
        timestamp: i64,
        nonce: &str,
        body_sha256: &str,
    ) -> String {
        let msg = worker_request_signing_bytes(method, path, timestamp, nonce, body_sha256);
        hex::encode(self.ed_sk.sign(&msg).to_bytes())
    }

    /// Sign `msg` with both Ed25519 and ML-DSA-65.
    pub fn sign(&self, msg: &[u8]) -> Result<HybridSignature, CryptoError> {
        let ed_sig = self.ed_sk.sign(msg);
        let pq_sig = self
            .pq_sk
            .try_sign_with_seed(&[0u8; 32], msg, b"calcum-v1")
            .map_err(|_| CryptoError::SigningFailed)?;
        Ok(HybridSignature {
            sig_alg: String::from(ALG_HYBRID_ED25519_MLDSA65),
            ed25519_sig_hex: hex::encode(ed_sig.to_bytes()),
            mldsa65_sig_hex: hex::encode(pq_sig),
        })
    }
}

impl HybridPublicKey {
    /// Canonical `sha256:<64-hex>` fingerprint of the hybrid public key bundle.
    pub fn sha256_fingerprint(&self) -> Result<String, CryptoError> {
        let ed_bytes = hex::decode(&self.ed25519_pk_hex).map_err(|_| CryptoError::InvalidHex)?;
        let pq_bytes = hex::decode(&self.mldsa65_pk_hex).map_err(|_| CryptoError::InvalidHex)?;
        let mut h = Sha256::new();
        h.update(self.key_alg.as_bytes());
        h.update(b":");
        h.update(&ed_bytes);
        h.update(&pq_bytes);
        Ok(format!("sha256:{}", hex::encode(h.finalize())))
    }

    /// Derive compact `wk_<32-hex>` worker identifier bound to `sha256_fingerprint`.
    pub fn worker_id(&self) -> Result<String, CryptoError> {
        let fp = self.sha256_fingerprint()?;
        Ok(format!("wk_{}", &fp[7..39]))
    }

    pub fn verify_worker_request(
        &self,
        method: &str,
        path: &str,
        timestamp: i64,
        nonce: &str,
        body_sha256: &str,
        sig_hex: &str,
    ) -> Result<(), CryptoError> {
        let msg = worker_request_signing_bytes(method, path, timestamp, nonce, body_sha256);
        self.verify_ed(&msg, sig_hex)
    }

    fn verify_ed(&self, msg: &[u8], sig_hex: &str) -> Result<(), CryptoError> {
        if self.key_alg != ALG_HYBRID_ED25519_MLDSA65 {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        let ed_pk_vec: Vec<u8> =
            hex::decode(&self.ed25519_pk_hex).map_err(|_| CryptoError::InvalidHex)?;
        let ed_pk_arr: [u8; 32] = ed_pk_vec
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let ed_vk =
            EdVerifyingKey::from_bytes(&ed_pk_arr).map_err(|_| CryptoError::InvalidKeyLength)?;

        let ed_sig_vec: Vec<u8> = hex::decode(sig_hex).map_err(|_| CryptoError::InvalidHex)?;
        let ed_sig_arr: [u8; 64] = ed_sig_vec
            .try_into()
            .map_err(|_| CryptoError::InvalidSignatureLength)?;
        let ed_sig = EdSig::from_bytes(&ed_sig_arr);
        ed_vk
            .verify_strict(msg, &ed_sig)
            .map_err(|_| CryptoError::VerificationFailed)
    }

    /// Verify BOTH Ed25519 and ML-DSA-65 signatures; fails if either leg is invalid.
    pub fn verify(&self, msg: &[u8], sig: &HybridSignature) -> Result<(), CryptoError> {
        if sig.sig_alg != ALG_HYBRID_ED25519_MLDSA65 {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        self.verify_ed(msg, &sig.ed25519_sig_hex)?;

        let pq_pk_vec: Vec<u8> =
            hex::decode(&self.mldsa65_pk_hex).map_err(|_| CryptoError::InvalidHex)?;
        let pq_pk_arr: [u8; ml_dsa_65::PK_LEN] = pq_pk_vec
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(pq_pk_arr)
            .map_err(|_| CryptoError::InvalidKeyLength)?;

        let pq_sig_vec: Vec<u8> =
            hex::decode(&sig.mldsa65_sig_hex).map_err(|_| CryptoError::InvalidHex)?;
        let pq_sig_arr: [u8; ml_dsa_65::SIG_LEN] = pq_sig_vec
            .try_into()
            .map_err(|_| CryptoError::InvalidSignatureLength)?;

        if !pq_pk.verify(msg, &pq_sig_arr, b"calcum-v1") {
            return Err(CryptoError::VerificationFailed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_domain_and_fields_are_bound() {
        let kp = HybridKeypair::from_seeds([7; 32], [8; 32]);
        let pk = kp.public_key();
        assert_eq!(
            worker_request_signing_bytes("POST", "/lease", -1, "abc", "sha256:x"),
            b"calcum-worker-req-v1\nPOST\n/lease\n-1\nabc\nsha256:x"
        );
        let sig = kp.sign_worker_request("POST", "/lease", -1, "abc", "sha256:x");
        assert_eq!(sig.len(), 128);
        assert_eq!(sig, sig.to_ascii_lowercase());
        assert!(
            pk.verify_worker_request("POST", "/lease", -1, "abc", "sha256:x", &sig)
                .is_ok()
        );
        assert!(
            pk.verify_worker_request("POST", "/lease", -1, "def", "sha256:x", &sig)
                .is_err()
        );
    }

    #[test]
    fn hybrid_sign_and_verify_roundtrip() {
        let kp = HybridKeypair::from_seeds([0x11u8; 32], [0x22u8; 32]);
        let pk = kp.public_key();
        let wid = pk.worker_id().unwrap();
        assert!(wid.starts_with("wk_"));
        assert_eq!(wid.len(), 35);

        let msg = b"{\"schema_version\":\"0.4\",\"status\":\"converged\"}";
        let sig = kp.sign(msg).unwrap();
        assert_eq!(pk.verify(msg, &sig), Ok(()));

        // Tampered message must fail.
        assert_eq!(
            pk.verify(b"tampered", &sig),
            Err(CryptoError::VerificationFailed)
        );

        // Tampered ML-DSA leg alone must fail even if Ed25519 is intact.
        let mut bad_pq = sig.clone();
        bad_pq.mldsa65_sig_hex.replace_range(
            0..2,
            if &bad_pq.mldsa65_sig_hex[0..2] == "00" {
                "ff"
            } else {
                "00"
            },
        );
        assert_eq!(
            pk.verify(msg, &bad_pq),
            Err(CryptoError::VerificationFailed)
        );

        // Tampered Ed25519 leg alone must fail even if ML-DSA is intact.
        let mut bad_ed = sig.clone();
        bad_ed.ed25519_sig_hex.replace_range(
            0..2,
            if &bad_ed.ed25519_sig_hex[0..2] == "00" {
                "ff"
            } else {
                "00"
            },
        );
        assert_eq!(
            pk.verify(msg, &bad_ed),
            Err(CryptoError::VerificationFailed)
        );
    }
}
