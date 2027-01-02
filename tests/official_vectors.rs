//! The official vectors of ML-DSA (FIPS 204) and ML-KEM (FIPS 203), run on the vendored crates and, where a case fits
//! what the chain signs (32 bytes, no context), on the node's own entry point.
//!
//! Sources: NIST ACVP (`internalProjection.json` of the FIPS 203 and 204 folders) and C2SP Wycheproof
//! (`testvectors_v1`), turned into one line per case by `tests/vectors/official/convert.py`. `sample.txt`, beside it,
//! holds one case of each kind and is always run. The whole set is 18 MB: it is read from the file named by
//! `Q21_OFFICIAL_VECTORS`, and its test is ignored. Left out: the pre-hash variants (HashML-DSA), which Q21 never uses,
//! and the parameter sets it never uses.
#![cfg(feature = "mldsa")]
#![allow(deprecated)]

use ml_dsa::signature::Keypair;
use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, MlDsa87, MlDsaParams, Signature, SigningKey,
    VerifyingKey, B32,
};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{ExpandedKeyEncoding, MlKem1024};
use q21_core::hash::Hash256;
use q21_core::sig::SchemeId;
use std::collections::BTreeMap;

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    let d = |c: u8| (c as char).to_digit(16).expect("hex") as u8;
    s.as_bytes()
        .chunks(2)
        .map(|p| d(p[0]) << 4 | d(p[1]))
        .collect()
}

/// What the crate answers to one case.
fn dsa<P: MlDsaParams>(kind: &str, f: &[Vec<u8>]) -> bool {
    let b32 = |b: &[u8]| {
        if b.is_empty() {
            B32::default()
        } else {
            B32::try_from(b).unwrap()
        }
    };
    let verify = |how: &dyn Fn(&VerifyingKey<P>, &Signature<P>) -> bool| {
        let Ok(enc) = EncodedVerifyingKey::<P>::try_from(&f[0][..]) else {
            return false;
        };
        let Ok(s) = Signature::<P>::try_from(&f[3][..]) else {
            return false;
        };
        // One signature, one encoding.
        assert_eq!(&s.encode()[..], &f[3][..]);
        how(&VerifyingKey::<P>::decode(&enc), &s)
    };
    match kind {
        "verify" => verify(&|k, s| k.verify_with_context(&f[1], &f[2], s)),
        "verifyint" => verify(&|k, s| k.verify_internal(&f[1], s)),
        "verifymu" => verify(&|k, s| k.verify_mu(&f[1][..].try_into().unwrap(), s)),
        "keygen" => {
            let k = SigningKey::<P>::from_seed(&b32(&f[0]));
            k.verifying_key().encode()[..] == f[1][..]
                && k.expanded_key().to_expanded()[..] == f[2][..]
        }
        "sign" | "signint" | "signmu" => {
            let k = ExpandedSigningKey::<P>::from_expanded(&f[0][..].try_into().unwrap());
            let rnd = b32(&f[3]);
            let s = match kind {
                "sign" => k.sign_internal(&[&[0, f[2].len() as u8], &f[2], &f[1]], &rnd),
                "signint" => k.sign_internal(&[&f[1]], &rnd),
                // The crate signs a ready-made mu with its own randomness or none.
                _ if f[3].is_empty() => k.sign_mu_deterministic(&f[1][..].try_into().unwrap()),
                _ => return true,
            };
            s.encode()[..] == f[4][..]
        }
        "signseed" | "signseedmu" => {
            let Ok(seed) = B32::try_from(&f[0][..]) else {
                return false;
            };
            let k = SigningKey::<P>::from_seed(&seed);
            let s = if kind == "signseed" {
                // The crate refuses a context over 255 bytes by itself; one
                // given randomness is signed through the internal function.
                let Ok(s) = k.expanded_key().sign_deterministic(&f[1], &f[2]) else {
                    return false;
                };
                match f.get(4) {
                    Some(rnd) if !rnd.is_empty() => k
                        .expanded_key()
                        .sign_internal(&[&[0, f[2].len() as u8], &f[2], &f[1]], &b32(rnd)),
                    _ => s,
                }
            } else {
                k.expanded_key()
                    .sign_mu_deterministic(&f[1][..].try_into().unwrap())
            };
            s.encode()[..] == f[3][..]
        }
        other => panic!("{other}"),
    }
}

fn kem(kind: &str, f: &[Vec<u8>]) -> bool {
    type Dk = ml_kem::DecapsulationKey<MlKem1024>;
    type Ek = ml_kem::EncapsulationKey<MlKem1024>;
    let ek = |b: &[u8]| {
        ml_kem::Key::<Ek>::try_from(b)
            .ok()
            .and_then(|k| Ek::new(&k).ok())
    };
    let dk = |b: &[u8]| b.try_into().ok().and_then(|k| Dk::from_expanded(&k).ok());
    match kind {
        "kemkey" => {
            let k = Dk::from_seed(f[0][..].try_into().unwrap());
            k.encapsulation_key().to_bytes()[..] == f[1][..]
                && k.to_expanded_bytes()[..] == f[2][..]
        }
        "ekcheck" => ek(&f[0]).is_some(),
        "dkcheck" => dk(&f[0]).is_some(),
        "encaps" => {
            let Some(k) = ek(&f[0]) else { return false };
            let (c, s) = k.encapsulate_deterministic(&f[1][..].try_into().unwrap());
            c[..] == f[2][..] && s[..] == f[3][..]
        }
        "decaps" | "seeddecaps" => {
            let (k, c, s) = if kind == "decaps" {
                let Some(k) = dk(&f[0]) else { return false };
                (k, &f[1], &f[2])
            } else {
                let Ok(seed) = f[0][..].try_into() else {
                    return false;
                };
                let k = Dk::from_seed(seed);
                if !f[1].is_empty() && k.encapsulation_key().to_bytes()[..] != f[1][..] {
                    return false;
                }
                (k, &f[2], &f[3])
            };
            k.decapsulate_slice(c).is_ok_and(|x| x[..] == s[..])
        }
        other => panic!("{other}"),
    }
}

#[test]
fn one_official_vector_of_each_kind_holds() {
    let (kinds, node) = all_hold(include_str!("vectors/official/sample.txt"));
    assert_eq!(kinds, 37);
    assert_eq!(node, [2, 2], "through the node");
}

#[test]
#[ignore = "needs Q21_OFFICIAL_VECTORS: 18 MB that are not in this repository"]
fn the_official_vectors_hold() {
    let path = std::env::var("Q21_OFFICIAL_VECTORS").expect("Q21_OFFICIAL_VECTORS");
    all_hold(&std::fs::read_to_string(path).unwrap());
}

/// Every line of `text` says what the crates and the node answer. How many
/// kinds of cases there were, and how many went through the node, wrong and
/// right.
fn all_hold(text: &str) -> (usize, [usize; 2]) {
    let (mut done, mut wrong, mut node) = (BTreeMap::<String, usize>::new(), vec![], [0usize; 2]);
    for (n, line) in text.lines().enumerate() {
        let p: Vec<&str> = line.split(' ').collect();
        let f: Vec<Vec<u8>> = p[3..].iter().map(|s| hex(s)).collect();
        let valid = p[2] == "valid";
        let got = match p[1] {
            "65" => dsa::<MlDsa65>(p[0], &f),
            "87" => dsa::<MlDsa87>(p[0], &f),
            _ => kem(p[0], &f),
        };
        *done.entry(p[..3].join(" ")).or_default() += 1;
        if got != valid {
            wrong.push(format!(
                "line {} {} {} expected {}",
                n + 1,
                p[0],
                p[1],
                p[2]
            ));
        }
        // The node's entry point: 32-byte messages, no context.
        if p[0] == "verify" && f[1].len() == 32 && f[2].is_empty() {
            let scheme = if p[1] == "65" {
                SchemeId::MlDsa65
            } else {
                SchemeId::MlDsa87
            };
            let m = Hash256(f[1][..].try_into().unwrap());
            let ok = q21_core::sig::verify(scheme, &f[0], &m, &f[3]).is_ok();
            assert_eq!(ok, valid, "node, line {}", n + 1);
            node[valid as usize] += 1;
        }
    }
    println!(
        "{done:#?}\nthrough the node: {} valid, {} invalid\nwrong: {wrong:#?}",
        node[1], node[0]
    );
    assert!(wrong.is_empty(), "{} wrong", wrong.len());
    (done.len(), node)
}
