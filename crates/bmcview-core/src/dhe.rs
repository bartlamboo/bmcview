//! Finite-field Diffie-Hellman key exchange for TLS 1.2.
//!
//! Some older BMCs speak TLS 1.2 without elliptic curves: they offer
//! `DHE_RSA` (and plain RSA key exchange, which the TLS library cannot do
//! and which has no forward secrecy). The library's stock provider has no
//! finite-field arithmetic, so a handshake with such a BMC ends in a
//! `HandshakeFailure` alert. [`provider`] adds, behind everything the stock
//! provider offers:
//!
//! * the suites `TLS_DHE_RSA_WITH_AES_128_GCM_SHA256` and
//!   `TLS_DHE_RSA_WITH_AES_256_GCM_SHA384`, built from the same AEAD, PRF
//!   and signature parts as their ECDHE twins;
//! * six groups: the 2048, 3072 and 4096-bit MODP groups of RFC 3526 and
//!   the ffdhe groups of the same sizes of RFC 7919.
//!
//! A server names its group by sending the prime and generator. Only these
//! six are accepted, and that is on purpose: all are safe primes, so the
//! only values of small order are 1 and p-1, and refusing those is a
//! complete check of the server's public value. For parameters of unknown
//! origin no such check exists. Nothing below 2048 bits is in the list.
//!
//! The server signs its parameters with the key of its certificate, and
//! that signature goes through the same verifier as for ECDHE, so the pin
//! check is not affected.

mod primes;

use std::sync::OnceLock;

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::zeroize::Zeroize;
use crypto_bigint::{BoxedUint, Odd};
use rustls::crypto::{
    ActiveKeyExchange, CipherSuiteCommon, CryptoProvider, KeyExchangeAlgorithm, SharedSecret,
    SupportedKxGroup,
};
use rustls::ffdhe_groups::{self, FfdheGroup};
use rustls::{
    CipherSuite, Error, NamedGroup, PeerMisbehaved, ProtocolVersion, SupportedCipherSuite,
    Tls12CipherSuite,
};

/// Bits of the private exponent. RFC 7919 §5.2 asks for at least 225 bits
/// with a 2048-bit safe prime and 325 with 4096; one size for all.
const EXPONENT_BITS: u32 = 384;

const GENERATOR: &[u8] = &[2];

/// A Diffie-Hellman group over a safe prime, generator 2.
#[derive(Debug)]
pub struct Group {
    name: NamedGroup,
    /// Big-endian, no leading zero.
    p: &'static [u8],
}

impl Group {
    /// `code` is what the group is called in the list of supported groups;
    /// it must lie in the finite-field range (0x0100–0x01ff). `p` must be
    /// a safe prime with 2 as a generator of its large subgroup: the
    /// check of the peer's value relies on it.
    pub const fn new(code: u16, p: &'static [u8]) -> Self {
        Self {
            name: NamedGroup::Unknown(code),
            p,
        }
    }

    const fn named(name: NamedGroup, p: &'static [u8]) -> Self {
        Self { name, p }
    }

    fn bits(&self) -> u32 {
        self.p.len() as u32 * 8
    }

    fn modulus(&self) -> BoxedMontyParams {
        let p = BoxedUint::from_be_slice_truncated(self.p, self.bits());
        let odd = Option::<Odd<BoxedUint>>::from(Odd::new(p)).expect("the prime is odd");
        BoxedMontyParams::new(odd)
    }

    fn power(&self, base: &[u8], x: &BoxedUint) -> Vec<u8> {
        let base = BoxedUint::from_be_slice_truncated(base, self.bits());
        let mut out = BoxedMontyForm::new(base, &self.modulus())
            .pow_bounded_exp(x, EXPONENT_BITS)
            .retrieve();
        let bytes = out.to_be_bytes().into_vec();
        out.zeroize();
        // Limbs round the width up; the prime's length is the wire width.
        bytes[bytes.len() - self.p.len()..].to_vec()
    }

    /// Our public value for the private exponent `x`, as wide as the prime.
    fn public(&self, x: &BoxedUint) -> Vec<u8> {
        self.power(GENERATOR, x)
    }

    /// The shared secret with `peer`, as wide as the prime. Refuses a
    /// value outside 2..=p-2.
    fn shared(&self, x: &BoxedUint, peer: &[u8]) -> Result<Vec<u8>, Error> {
        let bad = || Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
        let peer = match peer.iter().position(|b| *b != 0) {
            Some(first) => &peer[first..],
            None => return Err(bad()),
        };
        if peer.len() > self.p.len() {
            return Err(bad());
        }
        let mut y = vec![0u8; self.p.len()];
        y[self.p.len() - peer.len()..].copy_from_slice(peer);
        // p is odd, so p-1 differs from p in the last byte only.
        let mut p_minus_1 = self.p.to_vec();
        *p_minus_1.last_mut().expect("the prime is not empty") -= 1;
        let one = {
            let mut one = vec![0u8; self.p.len()];
            *one.last_mut().expect("the prime is not empty") = 1;
            one
        };
        // Public values of equal width: byte order is numeric order.
        if y <= one || y >= p_minus_1 {
            return Err(bad());
        }
        Ok(self.power(&y, x))
    }
}

/// What a client accepts, most common first.
static GROUPS: [Group; 6] = [
    Group::new(0x01fc, &primes::MODP_2048),
    Group::named(NamedGroup::FFDHE2048, ffdhe_groups::FFDHE2048.p),
    Group::new(0x01fd, &primes::MODP_3072),
    Group::named(NamedGroup::FFDHE3072, ffdhe_groups::FFDHE3072.p),
    Group::new(0x01fe, &primes::MODP_4096),
    Group::named(NamedGroup::FFDHE4096, ffdhe_groups::FFDHE4096.p),
];

impl SupportedKxGroup for Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let random = rustls::crypto::ring::default_provider().secure_random;
        let mut bytes = [0u8; (EXPONENT_BITS / 8) as usize];
        random
            .fill(&mut bytes)
            .map_err(|_| Error::FailedToGetRandomBytes)?;
        let x = BoxedUint::from_be_slice_truncated(&bytes, EXPONENT_BITS);
        bytes.zeroize();
        let public = self.public(&x);
        Ok(Box::new(Active {
            name: self.name,
            p: self.p,
            x,
            public,
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        Some(FfdheGroup {
            p: self.p,
            g: GENERATOR,
        })
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    /// TLS 1.2 only: a TLS 1.3 handshake is left exactly as it was.
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_2
    }
}

struct Active {
    name: NamedGroup,
    p: &'static [u8],
    x: BoxedUint,
    public: Vec<u8>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.x.zeroize();
    }
}

impl ActiveKeyExchange for Active {
    /// As wide as the prime; the library strips leading zeros for TLS 1.2.
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let group = Group::named(self.name, self.p);
        let mut secret = group.shared(&self.x, peer_pub_key)?;
        let out = SharedSecret::from(&secret[..]);
        secret.zeroize();
        Ok(out)
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        Some(FfdheGroup {
            p: self.p,
            g: GENERATOR,
        })
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

/// `model` with finite-field instead of elliptic-curve key exchange.
fn dhe_twin(model: SupportedCipherSuite, suite: CipherSuite) -> SupportedCipherSuite {
    let SupportedCipherSuite::Tls12(model) = model else {
        unreachable!("the models are TLS 1.2 suites")
    };
    SupportedCipherSuite::Tls12(Box::leak(Box::new(Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite,
            hash_provider: model.common.hash_provider,
            confidentiality_limit: model.common.confidentiality_limit,
        },
        kx: KeyExchangeAlgorithm::DHE,
        sign: model.sign,
        aead_alg: model.aead_alg,
        prf_provider: model.prf_provider,
    })))
}

/// The two DHE suites, made once.
pub fn suites() -> [SupportedCipherSuite; 2] {
    use rustls::crypto::ring::cipher_suite as ring;
    static SUITES: OnceLock<[SupportedCipherSuite; 2]> = OnceLock::new();
    *SUITES.get_or_init(|| {
        [
            dhe_twin(
                ring::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
            ),
            dhe_twin(
                ring::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
            ),
        ]
    })
}

/// The groups a client accepts.
pub fn groups() -> impl Iterator<Item = &'static dyn SupportedKxGroup> {
    GROUPS.iter().map(|g| g as &'static dyn SupportedKxGroup)
}

/// The stock provider, and after everything it offers the DHE suites and
/// groups of this module. A server that can do ECDHE still gets ECDHE.
pub fn provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites.extend(suites());
    provider.kx_groups.extend(groups());
    provider
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    fn digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// The exponent 0x0102…30 used for the known answers.
    fn x() -> BoxedUint {
        let bytes: Vec<u8> = (1..=48).collect();
        BoxedUint::from_be_slice_truncated(&bytes, EXPONENT_BITS)
    }

    /// 2^e mod p for a small e, as bytes.
    fn two_to(group: &Group, e: &[u8]) -> Vec<u8> {
        group.power(
            GENERATOR,
            &BoxedUint::from_be_slice_truncated(e, EXPONENT_BITS),
        )
    }

    /// Digest of the prime, of 2^x and of peer^x, where peer is 2 to the
    /// power of the SHA-256 of `label` written twice. Computed with
    /// Python's `pow()` from primes printed by OpenSSL, not by this code.
    const KNOWN: [(&str, usize, &str, &str, &str); 6] = [
        (
            "modp_2048",
            0,
            "d66436f79bbd6b2e38c0ffbd079be904d2641415e2e67140e09448be9a60890e",
            "c6bb6f5e574450b6ea4b3222e84df62562628476d37f4457509691d76012e1dc",
            "d5a10c1778bbadac4e3be66c5d48a5003554d99e9c58057b7d51d15c82cf6500",
        ),
        (
            "modp_3072",
            2,
            "48cf8b092fbce4359d9871abf74f98e25b6163379eaa15cd9087e800c6d1c55c",
            "3c53bf83dcbc85226c6a2b4509813df904976739b71df58a85386ee4b369bf8a",
            "58799153e8b6862041d99b1b7e664d6278cec38e88681d46c108fe14b56f67b7",
        ),
        (
            "modp_4096",
            4,
            "4ee95187682bcb230ad26a95205f6920e84708f6251b3894329b09ec23919e33",
            "98c3085677538ebfdd402b16495acba6e957e790870ccdca22443050c2fe4768",
            "7674897a78c00b5f14c96f3e8e0759c518af7a8da23d028180eca64cf71b238c",
        ),
        (
            "ffdhe2048",
            1,
            "9cd3b7f336872f46c09428d1bbc19877a4d440512cda8d1c1cf0cd6e33698966",
            "3e77339b97ec6440594ea41992dd8742f102f220cefadd0832d131a8fedcc1c1",
            "85745e2c4ef07d2c9125eef22cdafcb16730ea3e58265ca6ab1cd52623de3625",
        ),
        (
            "ffdhe3072",
            3,
            "0eaf67db3a839156d5013494a5318a772b5697d270d721f37f092efc69ea5a17",
            "6d3aec5998403220d1fc3c75f749bafc179616c891ea4a7d17eecfcacf8269e9",
            "331d44751c4cd6df6a0b0f8c6254740b219f5aeaa81dd5603b736585d4579653",
        ),
        (
            "ffdhe4096",
            5,
            "4648414224ac881b3d0dc59b466f96d06a558278776807797ecf1f66ff397b3e",
            "863b6f6eda7e7b9a65a1589bd51e601ce3ea81edc82888c30a13b2cd3ae90298",
            "113135ffaa0fffc98505c0fcaa52b65cf494471d66a4b06c5cb70ead00e73fc6",
        ),
    ];

    #[test]
    fn the_arithmetic_matches_answers_computed_elsewhere() {
        for (label, index, prime, public, shared) in KNOWN {
            let group = &GROUPS[index];
            assert_eq!(digest(group.p), prime, "{label}: the prime");
            assert_eq!(group.p[0], 0xff, "{label}: no leading zero");
            assert_eq!(digest(&group.public(&x())), public, "{label}: 2^x");
            let seed = Sha256::digest(label.as_bytes());
            let e = [seed.as_slice(), seed.as_slice()].concat();
            // 512 bits do not fit the bounded exponent: the full power.
            let peer = {
                let base = BoxedUint::from_be_slice_truncated(GENERATOR, group.bits());
                let e = BoxedUint::from_be_slice_truncated(&e, 512);
                let out = BoxedMontyForm::new(base, &group.modulus())
                    .pow(&e)
                    .retrieve()
                    .to_be_bytes();
                out[out.len() - group.p.len()..].to_vec()
            };
            let got = group.shared(&x(), &peer).expect("a valid peer value");
            assert_eq!(got.len(), group.p.len(), "{label}: as wide as the prime");
            assert_eq!(digest(&got), shared, "{label}: peer^x");
        }
    }

    /// A secret that starts with a zero byte keeps its width here (the
    /// library strips it for TLS 1.2); the answer is again from outside.
    #[test]
    fn a_secret_with_a_leading_zero_keeps_its_width() {
        let group = &GROUPS[0];
        let peer = two_to(group, &[0x01, 0x59]); // 2^345
        let got = group.shared(&x(), &peer).unwrap();
        assert_eq!(got.len(), 256);
        assert_eq!(got[0], 0);
        assert_eq!(
            digest(&got),
            "7d379389068c9aa3d302edf483d4bc4b765fc14512927b00e1753bc342ce0dc1"
        );
    }

    #[test]
    fn a_peer_value_of_small_order_or_out_of_range_is_refused() {
        let group = &GROUPS[0];
        let p = group.p.to_vec();
        let mut p_minus_1 = p.clone();
        *p_minus_1.last_mut().unwrap() -= 1;
        let mut p_minus_2 = p.clone();
        *p_minus_2.last_mut().unwrap() -= 2;
        let mut too_long = vec![1u8];
        too_long.extend_from_slice(&p);
        let padded_one = {
            let mut v = vec![0u8; 256];
            v[255] = 1;
            v
        };
        for (what, value) in [
            ("nothing", vec![]),
            ("zero", vec![0]),
            ("one", vec![1]),
            ("one, padded", padded_one),
            ("p-1", p_minus_1),
            ("p", p),
            ("longer than p", too_long),
        ] {
            assert!(
                group.shared(&x(), &value).is_err(),
                "{what} must be refused"
            );
        }
        // The edges that are fine, also with zeros in front.
        assert!(group.shared(&x(), &[2]).is_ok());
        assert!(group.shared(&x(), &[0, 0, 2]).is_ok());
        assert!(group.shared(&x(), &p_minus_2).is_ok());
    }

    #[test]
    fn two_sides_agree_and_every_exchange_has_a_fresh_key() {
        for group in &GROUPS {
            let a = group.start().unwrap();
            let b = group.start().unwrap();
            assert_ne!(a.pub_key(), b.pub_key(), "{:?}", group.name);
            assert_eq!(a.pub_key().len(), group.p.len());
            let (pa, pb) = (a.pub_key().to_vec(), b.pub_key().to_vec());
            let sa = a.complete(&pb).unwrap();
            let sb = b.complete(&pa).unwrap();
            assert_eq!(sa.secret_bytes(), sb.secret_bytes(), "{:?}", group.name);
        }
    }

    #[test]
    fn the_provider_keeps_the_stock_choices_first() {
        let stock = rustls::crypto::ring::default_provider();
        let ours = provider();
        let ids = |p: &CryptoProvider| -> Vec<CipherSuite> {
            p.cipher_suites.iter().map(|s| s.suite()).collect()
        };
        let names = |p: &CryptoProvider| -> Vec<NamedGroup> {
            p.kx_groups.iter().map(|g| g.name()).collect()
        };
        assert_eq!(ids(&ours)[..stock.cipher_suites.len()], ids(&stock)[..]);
        assert_eq!(
            ids(&ours)[stock.cipher_suites.len()..],
            [
                CipherSuite::TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
            ]
        );
        assert_eq!(names(&ours)[..stock.kx_groups.len()], names(&stock)[..]);
        assert_eq!(ours.kx_groups.len(), stock.kx_groups.len() + 6);
        for group in &ours.kx_groups[stock.kx_groups.len()..] {
            assert!(group.usable_for_version(ProtocolVersion::TLSv1_2));
            assert!(!group.usable_for_version(ProtocolVersion::TLSv1_3));
            let p = group.ffdhe_group().expect("a finite-field group").p;
            assert!(p.len() >= 256, "nothing below 2048 bits");
        }
    }
}
