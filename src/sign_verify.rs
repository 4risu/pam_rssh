use log::*;
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Public};
use ssh_agent::proto;
use ssh_agent::proto::public_key::PublicKey;
use ssh_agent::proto::from_bytes;

use super::error::RsshErr;

type ErrType = Box<dyn std::error::Error>;

trait ToOpensslKey {
    type OpensslKeyResult;
    fn to_pkey(&self) -> Self::OpensslKeyResult;
}
impl ToOpensslKey for PublicKey {
    type OpensslKeyResult = Result<(PKey<Public>, Option<MessageDigest>), ErrType>;

    fn to_pkey(&self) -> Self::OpensslKeyResult {
        let parse_ecdsa = |identifier: &String, q: &Vec<u8>| -> Self::OpensslKeyResult {
            let (nid, digest) = match identifier.as_str() {
                "nistp256" => (Nid::X9_62_PRIME256V1, Some(MessageDigest::sha256())),
                "nistp384" => (Nid::SECP384R1, Some(MessageDigest::sha384())),
                "nistp521" => (Nid::SECP521R1, Some(MessageDigest::sha512())),
                _ => return Err(RsshErr::ParsePubkeyErr.into_ptr()),
            };
            let group = EcGroup::from_curve_name(nid)?;
            debug!("    Curve group: {}", nid.long_name()?);
            let mut ctx = openssl::bn::BigNumContext::new()?;
            let pt = EcPoint::from_bytes(&group, &q, &mut ctx)?;
            let eckey = EcKey::from_public_key(&group, &pt)?;
            eckey.check_key()?;
            Ok((PKey::from_ec_key(eckey)?, digest))
        };
        debug!("SSH public key to OpenSSL format:");
        match self {
            PublicKey::EcDsa(input) => {
                debug!("    ECDSA key identifier={}", input.identifier);
                parse_ecdsa(&input.identifier, &input.q)
            }
            PublicKey::SkEcDsa(input) => {
                debug!("    ECDSA security key identifier={}", input.identifier);
                parse_ecdsa(&input.identifier, &input.q)
            }
            PublicKey::Ed25519(input) => {
                debug!("    ED25519 key");
                Ok((
                    PKey::public_key_from_raw_bytes(&input.enc_a, openssl::pkey::Id::ED25519)?,
                    None,
                ))
            }
            PublicKey::SkEd25519(input) => {
                debug!("    ED25519 security key");
                Ok((
                    PKey::public_key_from_raw_bytes(&input.enc_a, openssl::pkey::Id::ED25519)?,
                    None,
                ))
            }
            PublicKey::Rsa(input) => {
                debug!("    RSA key");
                use openssl::bn::BigNum;
                use openssl::rsa::Rsa;
                let e = BigNum::from_slice(&input.e)?;
                let n = BigNum::from_slice(&input.n)?;
                let rsa = Rsa::from_public_components(n, e)?;
                Ok((PKey::from_rsa(rsa)?, Some(MessageDigest::sha256())))
            }
            PublicKey::Dss(input) => {
                debug!("    DSA key");
                use openssl::bn::BigNum;
                use openssl::dsa::Dsa;
                let p = BigNum::from_slice(&input.p)?;
                let q = BigNum::from_slice(&input.q)?;
                let g = BigNum::from_slice(&input.g)?;
                let y = BigNum::from_slice(&input.y)?;
                let dsa = Dsa::from_public_components(p, q, g, y)?;
                Ok((PKey::from_dsa(dsa)?, Some(MessageDigest::sha1())))
            }
            // Composites of two keys: verify_signature() checks them on its own.
            PublicKey::MlDsa44Ed25519(_) | PublicKey::MlDsa87P384(_) => {
                Err(RsshErr::ParsePubkeyErr.into_ptr())
            }
        }
    }
}

fn build_asn1_integer(input: &[u8]) -> Vec<u8> {
    let mut bn = input;
    while bn.len() > 1 && bn[0] == 0 {
        bn = &bn[1..];
    }
    let mut header = if bn[0] & 0x80 == 0 {
        vec![0x02, bn.len() as u8]
    } else {
        vec![0x02, (bn.len() + 1) as u8, 0]
    };
    header.extend_from_slice(bn);
    header
}

fn decode_signature_blob(blob: &[u8], pubkey: &PublicKey) -> Result<Vec<u8>, ErrType> {
    match pubkey {
        PublicKey::SkEcDsa(_) | PublicKey::EcDsa(_) => {
            use openssl::bn::BigNum;
            use openssl::ecdsa::EcdsaSig;

            let data: proto::EcDsaSignatureData = from_bytes(&blob)?;
            trace!("ECDSA signature: r={:02X?} s={:02X?}", data.r, data.s);
            let r = BigNum::from_slice(&data.r)?;
            let s = BigNum::from_slice(&data.s)?;

            Ok(EcdsaSig::from_private_components(r, s)?.to_der()?)
        }
        PublicKey::Dss(_) => {
            if blob.len() != 40 {
                return Err(RsshErr::InvalidSigErr.into_ptr());
            }
            trace!(
                "DSA signature: r={:02X?} s={:02X?}",
                &blob[..20],
                &blob[20..]
            );
            // Blob to ASN.1 SEQUENCE(INTEGER,INTEGER)
            let mut r = build_asn1_integer(&blob[..20]);
            let mut s = build_asn1_integer(&blob[20..]);
            let mut seq = vec![0x30, (r.len() + s.len()) as u8];
            seq.append(&mut r);
            seq.append(&mut s);
            Ok(seq)
        }
        _ => {
            trace!("signature: blob={:02X?}", blob);
            Ok(blob.to_vec())
        }
    }
}

fn preprocess_content_and_sig(
    msg: &[u8],
    ssh_sig: &[u8],
    pubkey: &PublicKey,
    require_user_presence: bool,
) -> Result<(Vec<u8>, Vec<u8>), ErrType> {
    use byteorder::{BigEndian, WriteBytesExt};
    use openssl::sha::sha256;
    match pubkey {
        // regenerate the message as per U2F spec
        PublicKey::SkEcDsa(_) | PublicKey::SkEd25519(_) => {
            let sig: proto::SkSignature = from_bytes(ssh_sig)?;
            let app = match pubkey {
                PublicKey::SkEcDsa(k) => &k.application,
                PublicKey::SkEd25519(k) => &k.application,
                _ => panic!()
            };
            // Bit 0 of the flags byte is the U2F "user presence" bit. Without
            // it the key signed without a touch, so refuse the signature
            // unless the matching authorized_keys entry carries the
            // `no-touch-required` option.
            if require_user_presence && sig.flags & 0x01 == 0 {
                error!("user presence missing in security-key signature");
                return Err(RsshErr::InvalidSigErr.into_ptr());
            }
            let mut new_msg = Vec::with_capacity(32 + 1 + 4 + 32);
            new_msg.extend_from_slice(&sha256(app.as_bytes()));
            new_msg.push(sig.flags);
            new_msg.write_u32::<BigEndian>(sig.counter)?;
            new_msg.extend_from_slice(&sha256(msg));
            Ok((new_msg, decode_signature_blob(&sig.blob, pubkey)?))
        }
        // "msg" is untouched otherwise
        _ => {
            let sig: proto::Signature = from_bytes(ssh_sig)?;
            Ok((msg.to_vec(), decode_signature_blob(&sig.blob, pubkey)?))
        }
    }
}

/// Name of the composite ML-DSA-44 and Ed25519 algorithm in OpenSSH 10.6.
const MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519";

/// Name of the composite ML-DSA-87 and ECDSA P-384 algorithm in OpenSSH
/// after 10.6.
const MLDSA87_P384: &str = "ssh-mldsa87-p384";

/// The message that both halves of a composite signature over `msg` sign:
/// prefix, label of the algorithm, an empty context (its length byte only)
/// and the SHA-512 of `msg`.
#[cfg(ossl350)]
fn composite_message(label: &[u8], msg: &[u8]) -> Vec<u8> {
    use openssl::sha::sha512;

    const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

    let mut m_prime = Vec::with_capacity(PREFIX.len() + label.len() + 1 + 64);
    m_prime.extend_from_slice(PREFIX);
    m_prime.extend_from_slice(label);
    m_prime.push(0);
    m_prime.extend_from_slice(&sha512(msg));
    m_prime
}

/// Verifies the ML-DSA half of a composite signature. ML-DSA signs with the
/// label as its FIPS 204 context string.
#[cfg(ossl350)]
fn verify_mldsa(
    key_type: openssl::pkey::KeyType,
    pk: &[u8],
    label: &[u8],
    m_prime: &[u8],
    sig: &[u8],
) -> Result<bool, ErrType> {
    use openssl::md_ctx::MdCtx;

    let key = PKey::public_key_from_raw_bytes_ex(None, key_type, None, pk)?;
    let mut md_ctx = MdCtx::new()?;
    md_ctx
        .digest_verify_init(None, &key)?
        .set_context_string(label)?;
    // digest_verify() reports a signature that does not match as an error,
    // not as Ok(false), so any error counts as a failed verification.
    Ok(md_ctx.digest_verify(m_prime, sig).unwrap_or(false))
}

/// Verifies an `ssh-mldsa44-ed25519` signature blob over `msg`.
///
/// Follows OpenSSH 10.6 (`ssh-mldsa-eddsa.c`): the ML-DSA-44 and the Ed25519
/// signature are each made over the same composite message, and both must
/// hold.
#[cfg(ossl350)]
fn verify_mldsa44_ed25519(msg: &[u8], pk: &[u8], sig: &[u8]) -> Result<bool, ErrType> {
    use openssl::pkey::{Id, KeyType};
    use openssl::sign::Verifier;

    const MLDSA44_PK_LEN: usize = 1312;
    const MLDSA44_SIG_LEN: usize = 2420;
    const ED25519_PK_LEN: usize = 32;
    const ED25519_SIG_LEN: usize = 64;
    const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

    if pk.len() != MLDSA44_PK_LEN + ED25519_PK_LEN {
        return Err(RsshErr::ParsePubkeyErr.into_ptr());
    }
    if sig.len() != MLDSA44_SIG_LEN + ED25519_SIG_LEN {
        return Err(RsshErr::InvalidSigErr.into_ptr());
    }

    let m_prime = composite_message(LABEL, msg);
    let (mldsa_pk, ed25519_pk) = pk.split_at(MLDSA44_PK_LEN);
    let (mldsa_sig, ed25519_sig) = sig.split_at(MLDSA44_SIG_LEN);

    let mldsa_ok = verify_mldsa(KeyType::ML_DSA_44, mldsa_pk, LABEL, &m_prime, mldsa_sig)?;
    debug!("    ML-DSA-44 part valid: {}", mldsa_ok);

    let ed25519 = PKey::public_key_from_raw_bytes(ed25519_pk, Id::ED25519)?;
    let ed25519_ok = Verifier::new_without_digest(&ed25519)?.verify_oneshot(ed25519_sig, &m_prime)?;
    debug!("    Ed25519 part valid: {}", ed25519_ok);

    Ok(mldsa_ok && ed25519_ok)
}

/// Refuses `ssh-mldsa44-ed25519` signatures: OpenSSL before 3.5 has no ML-DSA.
#[cfg(not(ossl350))]
fn verify_mldsa44_ed25519(_msg: &[u8], _pk: &[u8], _sig: &[u8]) -> Result<bool, ErrType> {
    error!("{} keys need OpenSSL 3.5 or newer", MLDSA44_ED25519);
    Err(RsshErr::SignVerifyErr.into_ptr())
}

/// Verifies an `ssh-mldsa87-p384` signature blob over `msg`.
///
/// Follows OpenSSH's `ssh-mldsa-ecdsa.c`: as for `ssh-mldsa44-ed25519`, both
/// signatures are made over the same composite message and both must hold.
/// The P-384 half has the encoding of an ECDSA key and signature.
#[cfg(ossl350)]
fn verify_mldsa87_p384(msg: &[u8], pk: &[u8], sig: &[u8]) -> Result<bool, ErrType> {
    use openssl::pkey::KeyType;
    use openssl::sign::Verifier;
    use ssh_agent::proto::public_key::EcDsaPublicKey;

    const MLDSA87_PK_LEN: usize = 2592;
    const MLDSA87_SIG_LEN: usize = 4627;
    /// An uncompressed point, with its length in front.
    const P384_PK_LEN: usize = 4 + 97;
    const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

    if pk.len() != MLDSA87_PK_LEN + P384_PK_LEN {
        return Err(RsshErr::ParsePubkeyErr.into_ptr());
    }
    // The ECDSA numbers vary in length; decode_signature_blob() checks them.
    if sig.len() <= MLDSA87_SIG_LEN {
        return Err(RsshErr::InvalidSigErr.into_ptr());
    }

    let m_prime = composite_message(LABEL, msg);
    let (mldsa_pk, p384_pk) = pk.split_at(MLDSA87_PK_LEN);
    let (mldsa_sig, p384_sig) = sig.split_at(MLDSA87_SIG_LEN);

    let mldsa_ok = verify_mldsa(KeyType::ML_DSA_87, mldsa_pk, LABEL, &m_prime, mldsa_sig)?;
    debug!("    ML-DSA-87 part valid: {}", mldsa_ok);

    let p384 = PublicKey::EcDsa(EcDsaPublicKey {
        identifier: "nistp384".to_string(),
        q: from_bytes(p384_pk)?,
    });
    let p384_sig = decode_signature_blob(p384_sig, &p384)?;
    let (p384, digest) = p384.to_pkey()?;
    let digest = digest.ok_or_else(|| RsshErr::ParsePubkeyErr.into_ptr())?;
    let p384_ok = Verifier::new(digest, &p384)?.verify_oneshot(&p384_sig, &m_prime)?;
    debug!("    P-384 part valid: {}", p384_ok);

    Ok(mldsa_ok && p384_ok)
}

/// Refuses `ssh-mldsa87-p384` signatures: OpenSSL before 3.5 has no ML-DSA.
#[cfg(not(ossl350))]
fn verify_mldsa87_p384(_msg: &[u8], _pk: &[u8], _sig: &[u8]) -> Result<bool, ErrType> {
    error!("{} keys need OpenSSL 3.5 or newer", MLDSA87_P384);
    Err(RsshErr::SignVerifyErr.into_ptr())
}

pub fn verify_signature(
    raw_content: &[u8],
    pubkey: &PublicKey,
    ssh_signature: &[u8],
    require_user_presence: bool,
) -> Result<bool, ErrType> {
    use openssl::sign::Verifier;

    if let PublicKey::MlDsa44Ed25519(key) = pubkey {
        debug!("SSH public key: ML-DSA-44 and Ed25519 composite");
        let sig: proto::Signature = from_bytes(ssh_signature)?;
        if sig.algorithm != MLDSA44_ED25519 {
            return Err(RsshErr::InvalidSigErr.into_ptr());
        }
        return verify_mldsa44_ed25519(raw_content, &key.pk, &sig.blob);
    }
    if let PublicKey::MlDsa87P384(key) = pubkey {
        debug!("SSH public key: ML-DSA-87 and P-384 composite");
        let sig: proto::Signature = from_bytes(ssh_signature)?;
        if sig.algorithm != MLDSA87_P384 {
            return Err(RsshErr::InvalidSigErr.into_ptr());
        }
        return verify_mldsa87_p384(raw_content, &key.pk, &sig.blob);
    }

    let (content, signature) =
        preprocess_content_and_sig(raw_content, ssh_signature, pubkey, require_user_presence)?;
    let (pkey, digest) = pubkey.to_pkey()?;
    let mut verifier = digest.map_or(Verifier::new_without_digest(&pkey), |d| {
        Verifier::new(d, &pkey)
    })?;
    let ret = verifier.verify_oneshot(&signature, &content)?;

    Ok(ret)
}

pub fn gen_challenge() -> Result<Vec<u8>, ErrType> {
    let mut buffer: Vec<u8> = vec![0; 32];
    let buf_ref = buffer.as_mut_slice();
    openssl::rand::rand_bytes(buf_ref)?;
    Ok(buffer)
}

#[test]
fn test_dsa_sign_verify() {
    use openssl::dsa::Dsa;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::sign::{Signer, Verifier};

    // Generate a keypair
    let keypair = Dsa::generate(1024).unwrap();
    let keypair = PKey::from_dsa(keypair).unwrap();

    let data = b"hello, world!";
    let data2 = b"hola, mundo!";

    // Sign the data
    let mut signer = Signer::new(MessageDigest::sha256(), &keypair).unwrap();
    signer.update(data).unwrap();
    signer.update(data2).unwrap();
    let signature = signer.sign_to_vec().unwrap();

    println!(
        "signature={} len={}",
        base64::encode(&signature),
        signature.len()
    );

    // Verify the data
    let mut verifier = Verifier::new(MessageDigest::sha256(), &keypair).unwrap();
    verifier.update(data).unwrap();
    verifier.update(data2).unwrap();
    assert!(verifier.verify(&signature).unwrap());
}

#[test]
fn rejects_missing_user_presence() {
    use ssh_agent::proto::public_key::{Ed25519PublicKey, SkEd25519PublicKey};
    use ssh_agent::proto::to_bytes;

    let sk_key = PublicKey::SkEd25519(SkEd25519PublicKey {
        enc_a: vec![0; 32],
        application: "ssh:".to_string(),
    });
    let sk_sig = |flags: u8| {
        to_bytes(&proto::SkSignature {
            algorithm: "sk-ssh-ed25519@openssh.com".to_string(),
            blob: vec![0; 64],
            flags,
            counter: 1,
        })
        .unwrap()
    };

    // User presence bit clear: rejected, even with the verified bit set.
    assert!(preprocess_content_and_sig(b"msg", &sk_sig(0x00), &sk_key, true).is_err());
    assert!(preprocess_content_and_sig(b"msg", &sk_sig(0x04), &sk_key, true).is_err());
    // User presence bit set: accepted.
    assert!(preprocess_content_and_sig(b"msg", &sk_sig(0x01), &sk_key, true).is_ok());
    assert!(preprocess_content_and_sig(b"msg", &sk_sig(0x05), &sk_key, true).is_ok());

    // A non-security-key signature has no flags byte and is unchanged.
    let plain_key = PublicKey::Ed25519(Ed25519PublicKey { enc_a: vec![0; 32] });
    let plain_sig = to_bytes(&proto::Signature {
        algorithm: "ssh-ed25519".to_string(),
        blob: vec![0; 64],
    })
    .unwrap();
    let (msg, sig) = preprocess_content_and_sig(b"msg", &plain_sig, &plain_key, true).unwrap();
    assert_eq!(msg, b"msg".to_vec());
    assert_eq!(sig, vec![0; 64]);
}

#[test]
fn accepts_touchless_signature_when_not_required() {
    use ssh_agent::proto::public_key::{SkEcDsaPublicKey, SkEd25519PublicKey};
    use ssh_agent::proto::signature::EcDsaSignatureData;
    use ssh_agent::proto::to_bytes;

    let ed_key = PublicKey::SkEd25519(SkEd25519PublicKey {
        enc_a: vec![0; 32],
        application: "ssh:".to_string(),
    });
    let ed_sig = |flags: u8| {
        to_bytes(&proto::SkSignature {
            algorithm: "sk-ssh-ed25519@openssh.com".to_string(),
            blob: vec![0; 64],
            flags,
            counter: 7,
        })
        .unwrap()
    };
    let ecdsa_key = PublicKey::SkEcDsa(SkEcDsaPublicKey {
        identifier: "nistp256".to_string(),
        q: vec![0; 65],
        application: "ssh:".to_string(),
    });
    let ecdsa_blob = to_bytes(&EcDsaSignatureData {
        r: vec![1; 32],
        s: vec![1; 32],
    })
    .unwrap();
    let ecdsa_sig = |flags: u8| {
        to_bytes(&proto::SkSignature {
            algorithm: "sk-ecdsa-sha2-nistp256@openssh.com".to_string(),
            blob: ecdsa_blob.clone(),
            flags,
            counter: 7,
        })
        .unwrap()
    };

    // `no-touch-required` on the authorized_keys entry: the presence bit is
    // no longer enforced, and the flags byte still reaches the U2F message.
    for flags in [0x00u8, 0x01, 0x04, 0x05] {
        let (msg, _) = preprocess_content_and_sig(b"msg", &ed_sig(flags), &ed_key, false).unwrap();
        assert_eq!(msg[32], flags);
        let (msg, _) =
            preprocess_content_and_sig(b"msg", &ecdsa_sig(flags), &ecdsa_key, false).unwrap();
        assert_eq!(msg[32], flags);
    }
}

#[test]
fn rejects_missing_user_presence_ecdsa() {
    use ssh_agent::proto::public_key::SkEcDsaPublicKey;
    use ssh_agent::proto::signature::EcDsaSignatureData;
    use ssh_agent::proto::to_bytes;

    let sk_key = PublicKey::SkEcDsa(SkEcDsaPublicKey {
        identifier: "nistp256".to_string(),
        q: vec![0; 65],
        application: "ssh:".to_string(),
    });
    // Accepted signatures have their blob decoded as r||s, so build a minimal
    // valid one.
    let blob = to_bytes(&EcDsaSignatureData {
        r: vec![1; 32],
        s: vec![1; 32],
    })
    .unwrap();
    let sk_sig = |flags: u8| {
        to_bytes(&proto::SkSignature {
            algorithm: "sk-ecdsa-sha2-nistp256@openssh.com".to_string(),
            blob: blob.clone(),
            flags,
            counter: 1,
        })
        .unwrap()
    };

    // User presence bit clear: rejected, even with the verified bit set.
    assert!(preprocess_content_and_sig(b"msg", &sk_sig(0x00), &sk_key, true).is_err());
    assert!(preprocess_content_and_sig(b"msg", &sk_sig(0x04), &sk_key, true).is_err());
    // User presence bit set: accepted.
    assert!(preprocess_content_and_sig(b"msg", &sk_sig(0x01), &sk_key, true).is_ok());
    assert!(preprocess_content_and_sig(b"msg", &sk_sig(0x05), &sk_key, true).is_ok());
}

/// Parses the ML-DSA test key and its signature, made by OpenSSH 10.6's
/// ssh-agent over `MLDSA_TEST_MSG`.
///
/// To make new ones: `ssh-keygen -t mldsa44-ed25519`, add the key to an agent,
/// send it an SSH2_AGENTC_SIGN_REQUEST for `MLDSA_TEST_MSG` with flags 0, and
/// store the base64 of the returned signature blob in the `.sig` file.
#[cfg(test)]
fn mldsa_test_vector() -> (PublicKey, proto::Signature) {
    use base64::{engine::general_purpose, Engine as _};

    let line = include_str!("../testdata/mldsa44_ed25519.pub").to_string();
    let keys = super::auth_keys::parse_content_of_authorized_keys(&line).unwrap();
    assert_eq!(keys.len(), 1);
    let sig = general_purpose::STANDARD
        .decode(include_str!("../testdata/mldsa44_ed25519.sig").trim())
        .unwrap();
    (keys[0].pubkey.clone(), from_bytes(&sig).unwrap())
}

#[cfg(all(test, ossl350))]
const MLDSA_TEST_MSG: &[u8] = b"pam_rssh ML-DSA test";

#[test]
fn parses_mldsa44_ed25519_key() {
    let (key, sig) = mldsa_test_vector();
    match key {
        PublicKey::MlDsa44Ed25519(k) => assert_eq!(k.pk.len(), 1312 + 32),
        _ => panic!("not an ML-DSA key: {:?}", key),
    }
    assert_eq!(sig.algorithm, MLDSA44_ED25519);
    assert_eq!(sig.blob.len(), 2420 + 64);
}

#[test]
#[cfg(ossl350)]
fn verifies_mldsa44_ed25519_signature() {
    use ssh_agent::proto::to_bytes;

    let (key, sig) = mldsa_test_vector();
    let verify = |msg: &[u8], sig: &proto::Signature| {
        verify_signature(msg, &key, &to_bytes(sig).unwrap(), true)
    };

    assert!(verify(MLDSA_TEST_MSG, &sig).unwrap());
    assert!(!verify(b"another message", &sig).unwrap());

    // A change in either half fails: both signatures are checked.
    for at in [10, 2420 + 10] {
        let mut bad = sig.clone();
        bad.blob[at] ^= 1;
        assert!(!verify(MLDSA_TEST_MSG, &bad).unwrap(), "byte {} changed", at);
    }

    let mut renamed = sig.clone();
    renamed.algorithm = "ssh-ed25519".to_string();
    assert!(verify(MLDSA_TEST_MSG, &renamed).is_err());

    let mut short = sig.clone();
    short.blob.truncate(2420);
    assert!(verify(MLDSA_TEST_MSG, &short).is_err());
}

#[test]
fn rejects_malformed_mldsa44_ed25519() {
    use ssh_agent::proto::public_key::MlDsa44Ed25519PublicKey;
    use ssh_agent::proto::to_bytes;

    let (key, sig) = mldsa_test_vector();
    let msg = b"pam_rssh ML-DSA test";

    // Bytes after the signature blob.
    let mut trailing = to_bytes(&sig).unwrap();
    trailing.push(0);
    assert!(verify_signature(msg, &key, &trailing, true).is_err());

    // A public key one byte short.
    let short_key = match &key {
        PublicKey::MlDsa44Ed25519(k) => PublicKey::MlDsa44Ed25519(MlDsa44Ed25519PublicKey {
            pk: k.pk[..k.pk.len() - 1].to_vec(),
        }),
        _ => unreachable!(),
    };
    assert!(verify_signature(msg, &short_key, &to_bytes(&sig).unwrap(), true).is_err());
}

#[test]
#[cfg(not(ossl350))]
fn refuses_mldsa44_ed25519_without_mldsa() {
    use ssh_agent::proto::to_bytes;

    let (key, sig) = mldsa_test_vector();
    let msg = b"pam_rssh ML-DSA test";
    assert!(verify_signature(msg, &key, &to_bytes(&sig).unwrap(), true).is_err());
}

/// The `ssh-mldsa87-p384` test key with its signatures over `MLDSA_TEST_MSG`
/// and over "another message", made like the ones of `mldsa_test_vector()` by
/// the ssh-agent of OpenSSH's development tree (commit fd66e8855416).
#[cfg(test)]
fn mldsa87_test_vector() -> (PublicKey, proto::Signature, proto::Signature) {
    use base64::{engine::general_purpose, Engine as _};

    let line = include_str!("../testdata/mldsa87_p384.pub").to_string();
    let keys = super::auth_keys::parse_content_of_authorized_keys(&line).unwrap();
    assert_eq!(keys.len(), 1);
    let sig = |text: &str| {
        let blob = general_purpose::STANDARD.decode(text.trim()).unwrap();
        from_bytes(&blob).unwrap()
    };
    (
        keys[0].pubkey.clone(),
        sig(include_str!("../testdata/mldsa87_p384.sig")),
        sig(include_str!("../testdata/mldsa87_p384_other.sig")),
    )
}

#[test]
fn parses_mldsa87_p384_key() {
    let (key, sig, _) = mldsa87_test_vector();
    match key {
        PublicKey::MlDsa87P384(k) => assert_eq!(k.pk.len(), 2592 + 4 + 97),
        _ => panic!("not an ML-DSA-87 key: {:?}", key),
    }
    assert_eq!(sig.algorithm, MLDSA87_P384);
    assert!(sig.blob.len() > 4627);
}

#[test]
#[cfg(ossl350)]
fn verifies_mldsa87_p384_signature() {
    use ssh_agent::proto::to_bytes;

    let (key, sig, other) = mldsa87_test_vector();
    let verify = |msg: &[u8], sig: &proto::Signature| {
        verify_signature(msg, &key, &to_bytes(sig).unwrap(), true)
    };

    assert!(verify(MLDSA_TEST_MSG, &sig).unwrap());
    assert!(verify(b"another message", &other).unwrap());
    assert!(!verify(b"another message", &sig).unwrap());
    assert!(!verify(MLDSA_TEST_MSG, &other).unwrap());

    // One genuine half is not enough, whichever it is.
    let mixed = proto::Signature {
        algorithm: sig.algorithm.clone(),
        blob: [&sig.blob[..4627], &other.blob[4627..]].concat(),
    };
    assert!(!verify(MLDSA_TEST_MSG, &mixed).unwrap());
    assert!(!verify(b"another message", &mixed).unwrap());

    // A byte changed in the ML-DSA half, in r, and in s (the last byte).
    for at in [10, 4627 + 4 + 10, sig.blob.len() - 1] {
        let mut bad = sig.clone();
        bad.blob[at] ^= 1;
        assert!(!verify(MLDSA_TEST_MSG, &bad).unwrap(), "byte {} changed", at);
    }
}

#[test]
fn rejects_malformed_mldsa87_p384() {
    use byteorder::{BigEndian, ByteOrder};
    use ssh_agent::proto::public_key::MlDsa87P384PublicKey;
    use ssh_agent::proto::to_bytes;

    let (key, sig, _) = mldsa87_test_vector();
    let msg = b"pam_rssh ML-DSA test";
    let verify = |key: &PublicKey, sig: &proto::Signature| {
        verify_signature(msg, key, &to_bytes(sig).unwrap(), true)
    };

    // Bytes after the signature blob.
    let mut trailing = to_bytes(&sig).unwrap();
    trailing.push(0);
    assert!(verify_signature(msg, &key, &trailing, true).is_err());

    let mut renamed = sig.clone();
    renamed.algorithm = MLDSA44_ED25519.to_string();
    assert!(verify(&key, &renamed).is_err());

    // No P-384 half, only r of it, an s cut short, and a byte after s.
    let r_end = 4627 + 4 + BigEndian::read_u32(&sig.blob[4627..]) as usize;
    for len in [4626, 4627, r_end, sig.blob.len() - 1, sig.blob.len() + 1] {
        let mut bad = sig.clone();
        bad.blob.resize(len, 0);
        assert!(verify(&key, &bad).is_err(), "blob of {} bytes", len);
    }

    // A public key one byte short, one byte too long, and with a point that is
    // not on the curve.
    let pk = match &key {
        PublicKey::MlDsa87P384(k) => k.pk.clone(),
        _ => unreachable!(),
    };
    let mut off_curve = pk.clone();
    *off_curve.last_mut().unwrap() ^= 1;
    for bad in [pk[..pk.len() - 1].to_vec(), [&pk[..], &[0]].concat(), off_curve] {
        let bad = PublicKey::MlDsa87P384(MlDsa87P384PublicKey { pk: bad });
        assert!(verify(&bad, &sig).is_err());
    }
}

#[test]
#[cfg(not(ossl350))]
fn refuses_mldsa87_p384_without_mldsa() {
    use ssh_agent::proto::to_bytes;

    let (key, sig, _) = mldsa87_test_vector();
    let msg = b"pam_rssh ML-DSA test";
    assert!(verify_signature(msg, &key, &to_bytes(&sig).unwrap(), true).is_err());
}
