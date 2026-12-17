// Licensed under the Apache-2.0 license

//! Appraises attestation evidence: compares what the device measured with
//! what the images that it should run measure to.
//!
//! [`ReferenceValues::from_images`] computes the expected measurements.
//! [`appraise`] compares them with the DICE TCB infos of the device's
//! certificates and with the quote of Caliptra's PCRs. The caller checks the
//! signatures of both first: this module only compares digests.

use caliptra_auth_man_types::AuthManifestPreamble;
use caliptra_image_types::{ImageManifest, ImageTocEntry};
use serde::Serialize;
use sha2::{Digest, Sha384};
use zerocopy::FromBytes;

use crate::x509::{hex, CertificateInfo};

/// Size in bytes of a PCR and of a measurement.
const DIGEST_LEN: usize = 48;

/// The PCR that Caliptra's FMC extends with the digest of the runtime.
const RUNTIME_PCR: usize = 2;

/// The expected measurement of one component.
#[derive(Clone, Debug)]
struct Reference {
    /// The component, e.g. "MCU firmware".
    component: &'static str,
    /// The type of the TCB info that has the measurement.
    tcb_type: &'static str,
    digest: [u8; DIGEST_LEN],
}

/// The measurements of a device that runs a given set of images.
#[derive(Clone, Debug)]
pub struct ReferenceValues {
    tcbs: Vec<Reference>,
    /// The value of [`RUNTIME_PCR`].
    runtime_pcr: [u8; DIGEST_LEN],
}

/// The bytes of the firmware that `entry` of the bundle's manifest describes.
fn firmware<'a>(bundle: &'a [u8], entry: &ImageTocEntry) -> Result<&'a [u8], String> {
    entry
        .image_range()
        .ok()
        .and_then(|range| bundle.get(range.start as usize..range.end as usize))
        .ok_or_else(|| "the Caliptra firmware bundle is cut short".into())
}

impl ReferenceValues {
    /// Computes the measurements of a device that boots `caliptra_fw` (a
    /// Caliptra firmware bundle), `soc_manifest` and `mcu_fw` after a cold
    /// reset. Fails if the bundle or the manifest is too short to hold what
    /// its header describes.
    pub fn from_images(
        caliptra_fw: &[u8],
        soc_manifest: &[u8],
        mcu_fw: &[u8],
    ) -> Result<Self, String> {
        let (bundle, _) = ImageManifest::read_from_prefix(caliptra_fw)
            .map_err(|_| "the Caliptra firmware bundle has no manifest")?;
        let preamble = soc_manifest
            .get(..size_of::<AuthManifestPreamble>())
            .ok_or("the SoC manifest has no preamble")?;

        let fmc = Sha384::digest(firmware(caliptra_fw, &bundle.fmc)?);
        let runtime = Sha384::digest(firmware(caliptra_fw, &bundle.runtime)?);
        // The PCR starts at zero and is extended once.
        let runtime_pcr = Sha384::new()
            .chain_update([0; DIGEST_LEN])
            .chain_update(runtime)
            .finalize();
        // Caliptra measures what the vendor signed in the preamble (the
        // version, the SVN, the flags and the vendor's manifest keys) and
        // what the owner signed (the same fields and the owner's keys).
        let manifest = |ranges: &[std::ops::Range<u32>]| {
            let mut hash = Sha384::new();
            for range in ranges {
                hash.update(&preamble[range.start as usize..range.end as usize]);
            }
            hash.finalize()
        };
        let vendor = manifest(&[AuthManifestPreamble::vendor_signed_data_range()]);
        let owner = manifest(&AuthManifestPreamble::owner_signed_data_ranges());

        let tcbs = [
            ("Caliptra FMC", "CALIPTRA_2_X_FMC_FIRMWARE_INFO", fmc),
            ("Caliptra runtime", "CALIPTRA_2_X_RT_FIRMWARE_INFO", runtime),
            ("Caliptra runtime", "RTMR", runtime_pcr),
            ("SoC manifest, vendor part", "SOMV", vendor),
            ("SoC manifest, owner part", "SOMO", owner),
            ("MCU firmware", "MCFW", Sha384::digest(mcu_fw)),
        ]
        .map(|(component, tcb_type, digest)| Reference {
            component,
            tcb_type,
            digest: digest.into(),
        });
        Ok(Self {
            tcbs: tcbs.into(),
            runtime_pcr: runtime_pcr.into(),
        })
    }
}

/// How a measurement compares with its reference value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The measurement is the reference value.
    Match,
    /// The measurement differs from the reference value.
    Mismatch,
    /// The evidence does not have the measurement.
    Missing,
    /// There is no reference value for the measurement.
    NoReference,
}

/// The appraisal of one measurement.
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    /// The component that was measured, or the type of its TCB info if there
    /// is no reference value for it.
    pub component: String,
    /// Where the measurement is, e.g. "Leaf certificate, MCFW".
    pub evidence: String,
    pub verdict: Verdict,
    /// The measurement in hex, unless it is missing.
    pub measured: Option<String>,
    /// The reference value in hex, if there is one.
    pub expected: Option<String>,
}

impl Finding {
    /// Whether the device may run something other than the reference images:
    /// the measurement differs from its reference value or is missing.
    pub fn is_failure(&self) -> bool {
        matches!(self.verdict, Verdict::Mismatch | Verdict::Missing)
    }
}

fn finding(
    component: &str,
    evidence: String,
    measured: Option<String>,
    expected: Option<String>,
) -> Finding {
    let verdict = match (&measured, &expected) {
        (_, None) => Verdict::NoReference,
        (None, _) => Verdict::Missing,
        (Some(measured), Some(expected)) if measured == expected => Verdict::Match,
        _ => Verdict::Mismatch,
    };
    Finding {
        component: component.into(),
        evidence,
        verdict,
        measured,
        expected,
    }
}

/// Compares the TCB infos of `certificates` (each with its name, e.g.
/// "Leaf") and the `pcrs` of a quote, 48 bytes each, with `references`.
///
/// Returns a finding for each TCB info, each reference value that no TCB info
/// answers to, and the PCR of the runtime. If several TCB infos have the same
/// type, each is compared, so a device cannot hide a measurement behind a
/// second one that matches.
pub fn appraise(
    references: &ReferenceValues,
    certificates: &[(&str, CertificateInfo)],
    pcrs: &[u8],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen = Vec::new();
    for (name, certificate) in certificates {
        for tcb in certificate.tcb_infos() {
            let tcb_type = tcb.tcb_type.unwrap_or("no type");
            let reference = references.tcbs.iter().find(|r| r.tcb_type == tcb_type);
            seen.push(tcb_type);
            findings.push(finding(
                reference.map_or(tcb_type, |r| r.component),
                format!("{name} certificate, {tcb_type}"),
                tcb.fwid.map(Into::into),
                reference.map(|r| hex(&r.digest)),
            ));
        }
    }
    for reference in &references.tcbs {
        if !seen.contains(&reference.tcb_type) {
            findings.push(finding(
                reference.component,
                format!("No TCB info of type {}", reference.tcb_type),
                None,
                Some(hex(&reference.digest)),
            ));
        }
    }
    findings.push(finding(
        "Caliptra runtime",
        format!("Quote, PCR {RUNTIME_PCR}"),
        pcrs.chunks_exact(DIGEST_LEN).nth(RUNTIME_PCR).map(hex),
        Some(hex(&references.runtime_pcr)),
    ));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509;

    const LEAF: &[u8] = include_bytes!("../tests/data/chain/leaf.der");

    /// The digest of the leaf's TCB info of type "WFCM".
    const MEASURED: &str = "de25664223387585c567c43522e88206eae436de370e596b9992fdd8f927b6e1414822ba71686dbe44d7e0e2683e2391";

    fn references(tcb_type: &'static str, digest: [u8; DIGEST_LEN]) -> ReferenceValues {
        ReferenceValues {
            tcbs: vec![Reference {
                component: "Firmware",
                tcb_type,
                digest,
            }],
            runtime_pcr: [2; DIGEST_LEN],
        }
    }

    /// PCR n holds the byte n.
    fn pcrs() -> Vec<u8> {
        (0..4).flat_map(|n| [n; DIGEST_LEN]).collect()
    }

    fn verdicts(references: &ReferenceValues, leaves: usize, pcrs: &[u8]) -> Vec<Verdict> {
        let leaf = ("Leaf", x509::describe(LEAF).unwrap());
        appraise(references, &vec![leaf; leaves], pcrs)
            .iter()
            .filter(|finding| finding.verdict != Verdict::NoReference)
            .map(|finding| finding.verdict)
            .collect()
    }

    #[test]
    fn compares_measurements_with_their_references() {
        let mut digest = [0; DIGEST_LEN];
        for (byte, digits) in digest.iter_mut().zip(MEASURED.as_bytes().chunks(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap();
        }
        let matching = references("WFCM", digest);
        assert_eq!(verdicts(&matching, 1, &pcrs()), [Verdict::Match; 2]);
        // Each TCB info of a type is compared.
        assert_eq!(verdicts(&matching, 2, &pcrs()), [Verdict::Match; 3]);
        assert_eq!(
            verdicts(&references("WFCM", [0; DIGEST_LEN]), 1, &pcrs()),
            [Verdict::Mismatch, Verdict::Match]
        );
        assert_eq!(
            verdicts(&matching, 1, &[0; 4 * DIGEST_LEN]),
            [Verdict::Match, Verdict::Mismatch]
        );
    }

    #[test]
    fn reports_evidence_that_is_missing() {
        let other = references("MCFW", [0; DIGEST_LEN]);
        assert_eq!(
            verdicts(&other, 1, &pcrs()),
            [Verdict::Missing, Verdict::Match]
        );
        assert_eq!(verdicts(&other, 0, &[]), [Verdict::Missing; 2]);
    }

    #[test]
    fn rejects_images_that_are_cut_short() {
        assert!(ReferenceValues::from_images(&[], &[], &[]).is_err());
        assert!(ReferenceValues::from_images(&[0xff; 1 << 16], &[], &[]).is_err());
        assert!(ReferenceValues::from_images(&[0; 1 << 16], &[0; 100], &[]).is_err());
    }
}
