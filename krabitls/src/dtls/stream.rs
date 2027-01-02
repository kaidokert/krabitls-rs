//! Public blocking DTLS 1.3 client over a [`DatagramTransport`].
//!
//! [`DtlsStream`] is the outward-facing façade over the internal driver: it takes
//! its crypto backends and certificate parser from a [`ClientConfig`] (default
//! [`DefaultConfig`], the bundled RustCrypto + DER) and fixes the cipher suite at
//! compile time — AES-128-GCM-SHA256 when `cipher-aes` is built, otherwise
//! ChaCha20-Poly1305-SHA256 — leaving the trust decision to a
//! caller [`VerifyStrategy`]. This is the DTLS analogue of
//! [`TlsStream`](crate::client::TlsStream).

use crate::client::{ClientConfig, DefaultConfig};
use crate::dtls::client::{DtlsClient, DtlsClientError};
use crate::dtls::record::DtlsSuite;
use crate::dtls::transport::DatagramTransport;
use crate::traits::KxBackend;
use crate::traits::verify_strategy::VerifyStrategy;

/// The single compile-time suite the façade speaks: AES-128-GCM when
/// `cipher-aes` is built, else ChaCha20-Poly1305. A `no_std` DTLS client is
/// built for exactly one suite.
#[cfg(feature = "cipher-aes")]
type ConfiguredDtlsSuite = crate::aead::Aes128GcmSha256;
#[cfg(all(not(feature = "cipher-aes"), feature = "chacha20"))]
type ConfiguredDtlsSuite = crate::aead::ChaCha20Poly1305Sha256;

/// A connected DTLS 1.3 client: owns the datagram transport, the machine and
/// the negotiated epoch-3 application keys.
// `DtlsSuite` is a crate-internal sealed trait; the bound is an implementation
// detail of which suite the config selects, not caller-nameable surface.
#[allow(private_bounds)]
pub struct DtlsStream<T: DatagramTransport, C: ClientConfig = DefaultConfig>
where
    ConfiguredDtlsSuite: DtlsSuite,
{
    client: DtlsClient<ConfiguredDtlsSuite, C::Machine>,
    machine: C::Machine,
    transport: T,
}

#[allow(private_bounds)]
impl<T: DatagramTransport, C: ClientConfig> DtlsStream<T, C>
where
    ConfiguredDtlsSuite: DtlsSuite,
{
    /// Drive a full DTLS 1.3 handshake over `transport` and return a ready
    /// stream. `strategy` decides trust in the server certificate chain;
    /// `hostname`, when `Some`, is matched against the leaf SAN (`None` skips the
    /// check — sound only when the strategy pins the key). `rng` supplies the
    /// ephemeral X25519 key entropy; `client_random` is caller-supplied entropy;
    /// `flight_buf` receives the reassembled server flight and must fit it (a few
    /// KiB).
    ///
    /// `MAX_CHAIN` bounds the accepted certificate-chain length. `flight_buf`
    /// receives the reassembled server flight and `reasm_buf` is scratch for
    /// fragment reassembly; both must fit the whole flight.
    /// `client_cid` (RFC 9146), when `Some`, is the connection id the client
    /// advertises; if the server agrees, records carry connection ids afterward.
    ///
    /// The transcript hash, the key schedule and the record AEAD run on
    /// `C::Machine::default()`. [`connect_on`](Self::connect_on) takes the
    /// machine instead.
    #[allow(clippy::too_many_arguments)]
    pub fn connect<V, Rng, const MAX_CHAIN: usize>(
        transport: T,
        strategy: &V,
        hostname: Option<&str>,
        client_cid: Option<&[u8]>,
        rng: &mut Rng,
        client_random: &[u8; 32],
        flight_buf: &mut [u8],
        reasm_buf: &mut [u8],
    ) -> Result<Self, DtlsClientError<T::Error>>
    where
        V: VerifyStrategy<C::Verifiers>,
        Rng: rand_core::TryCryptoRng + ?Sized,
        C::Machine: Default,
    {
        Self::connect_on::<V, Rng, MAX_CHAIN>(
            C::Machine::default(),
            transport,
            strategy,
            hostname,
            client_cid,
            rng,
            client_random,
            flight_buf,
            reasm_buf,
        )
    }

    /// [`connect`](Self::connect) on `machine`, which the stream keeps: it
    /// holds the application keys. With `type Machine = &mut Board` the
    /// stream gives the keys back and the board is free when it is dropped.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_on<V, Rng, const MAX_CHAIN: usize>(
        mut machine: C::Machine,
        mut transport: T,
        strategy: &V,
        hostname: Option<&str>,
        client_cid: Option<&[u8]>,
        rng: &mut Rng,
        client_random: &[u8; 32],
        flight_buf: &mut [u8],
        reasm_buf: &mut [u8],
    ) -> Result<Self, DtlsClientError<T::Error>>
    where
        V: VerifyStrategy<C::Verifiers>,
        Rng: rand_core::TryCryptoRng + ?Sized,
    {
        let client = DtlsClient::<ConfiguredDtlsSuite, C::Machine>::connect::<
            T,
            V,
            C::Verifiers,
            Rng,
            C::CertParser,
            <C::Kx as KxBackend<C::Machine>>::X25519,
            MAX_CHAIN,
        >(
            &mut transport,
            &mut machine,
            strategy,
            hostname,
            client_cid,
            rng,
            client_random,
            flight_buf,
            reasm_buf,
        )?;
        Ok(Self {
            client,
            machine,
            transport,
        })
    }

    /// Seal `payload` as an application_data record and send it. `out` is scratch
    /// for the sealed record and must exceed `payload.len()` by the record
    /// overhead (header + tag).
    pub fn send(
        &mut self,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<(), DtlsClientError<T::Error>> {
        self.client
            .send(&mut self.transport, &mut self.machine, payload, out)
    }

    /// Receive and decrypt the next application_data record into `buf`, returning
    /// its length. Post-handshake control records are handled internally;
    /// `Ok(None)` means the transport timed out.
    pub fn recv(&mut self, buf: &mut [u8]) -> Result<Option<usize>, DtlsClientError<T::Error>> {
        self.client
            .recv(&mut self.transport, &mut self.machine, buf)
    }

    /// The underlying transport, e.g. to close it.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }
}

#[allow(private_bounds)]
impl<T: DatagramTransport, C: ClientConfig> Drop for DtlsStream<T, C>
where
    ConfiguredDtlsSuite: DtlsSuite,
{
    fn drop(&mut self) {
        self.client.discard(&mut self.machine);
    }
}
