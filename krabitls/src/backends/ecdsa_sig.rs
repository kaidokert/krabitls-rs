//! The DER `ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`) that TLS 1.3
//! CertificateVerify and X.509 certificate signatures carry, and its decoding
//! to fixed-width IEEE-P1363 `r || s`.

/// Verification failure (kept opaque — surfaces upstream as a cert / CV error).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct EcdsaVerifyError;

/// Wire DER `ECDSA-Sig-Value` (`SEQUENCE { r, s }`) as carried by a cert outer
/// signature or a CertificateVerify. Borrows the signature bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcdsaDerSig<'a>(pub &'a [u8]);

impl<'a> EcdsaDerSig<'a> {
    /// The DER `ECDSA-Sig-Value` (`SEQUENCE { r, s }`) as it arrived on the
    /// wire — what an external `SigVerifierProvider` verifier hands to its
    /// backend (e.g. a hardware PKA).
    #[must_use]
    pub const fn as_der(&self) -> &'a [u8] {
        self.0
    }
}

fn take<'a>(p: &mut &'a [u8], n: usize) -> Result<&'a [u8], EcdsaVerifyError> {
    if p.len() < n {
        return Err(EcdsaVerifyError);
    }
    let (head, tail) = p.split_at(n);
    *p = tail;
    Ok(head)
}

fn read_tlv<'a>(p: &mut &'a [u8], tag: u8) -> Result<&'a [u8], EcdsaVerifyError> {
    if take(p, 1)?[0] != tag {
        return Err(EcdsaVerifyError);
    }
    // DER long-form lengths must be minimal: reject a form that could have
    // used a shorter one (TLS/X.509 mandate DER, not BER).
    let len = match take(p, 1)?[0] {
        n if n < 0x80 => n as usize,
        0x81 => match take(p, 1)?[0] {
            n if n >= 0x80 => n as usize,
            _ => return Err(EcdsaVerifyError),
        },
        0x82 => {
            let b = take(p, 2)?;
            let n = ((b[0] as usize) << 8) | b[1] as usize;
            if n < 0x100 {
                return Err(EcdsaVerifyError);
            }
            n
        }
        _ => return Err(EcdsaVerifyError),
    };
    take(p, len)
}

/// Big-endian, left-pad a DER INTEGER value into `out`. `r`/`s` are positive,
/// minimally-encoded DER INTEGERs: a set high bit with no `0x00` prefix is a
/// negative encoding, and a `0x00` prefix is legal only to clear an otherwise-set
/// MSB. Reject both, and any further redundant leading zeros (strict DER — TLS
/// 1.3 / RFC 5280, guards against signature-encoding malleability).
fn int_to_padded(v: &[u8], out: &mut [u8]) -> Result<(), EcdsaVerifyError> {
    if v.is_empty() || v[0] & 0x80 != 0 {
        return Err(EcdsaVerifyError);
    }
    if v.len() > 1 && v[0] == 0 && v[1] & 0x80 == 0 {
        return Err(EcdsaVerifyError);
    }
    let val = if v.len() > 1 && v[0] == 0 { &v[1..] } else { v };
    let start = out.len().checked_sub(val.len()).ok_or(EcdsaVerifyError)?;
    out.fill(0);
    out[start..].copy_from_slice(val);
    Ok(())
}

/// Decode `SEQUENCE { r, s }` into `out` (`2 * eb` bytes: `r || s`).
pub(crate) fn der_sig_to_p1363(
    der: &[u8],
    eb: usize,
    out: &mut [u8],
) -> Result<(), EcdsaVerifyError> {
    if out.len() != 2 * eb {
        return Err(EcdsaVerifyError);
    }
    let mut outer = der;
    let mut body = read_tlv(&mut outer, 0x30)?;
    if !outer.is_empty() {
        return Err(EcdsaVerifyError);
    }
    let r = read_tlv(&mut body, 0x02)?;
    let s = read_tlv(&mut body, 0x02)?;
    if !body.is_empty() {
        return Err(EcdsaVerifyError);
    }
    int_to_padded(r, &mut out[..eb])?;
    int_to_padded(s, &mut out[eb..])
}
