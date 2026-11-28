//! Bounded authenticated N03 clock exchanges over provisioned N02 peer keys.
//!
//! Each endpoint has a distinct pairwise clock channel key. The member stores
//! it under the coordinator's peer identity; the coordinator stores the same
//! key under that member's identity. Both labels, group, epoch, numeric clock
//! leader, sequence and timestamps are authenticated. Provisioning must not
//! share a member's channel key with another member. A symmetric MAC proves
//! possession of that channel key, not honesty of either admitted endpoint.
//! These peer labels are provisioned key-slot aliases, not arbitrary inventory
//! UUIDs or display names. Their mapping to the local member is an owner input.
//!
//! The request uses N02's request context and magic `FFCQ`; the response uses
//! N02's reply context and magic `FFCS`. Version 1 uses fixed zero-padded label
//! fields and big-endian integers. A request is exactly 200 bytes and a response
//! exactly 216 bytes; malformed lengths are refused before parsing/allocation.
//! No other request/reply, padding or trailing-byte interpretation is accepted.
//!
//! This module opens no socket, changes no lease, and does not read a clock.
//! The owner samples t1/t4 with its monotonic platform clock, t4 after checking
//! the response MAC. The coordinator samples t2 on receipt and t3 immediately
//! before signing/sending; any intervening scheduling delay remains part of
//! the measured exchange. [`franken_clock::group::GroupClock`] owns outstanding
//! requests, replay, delay/uncertainty, discontinuity and expiry checks. Its
//! per-boot sequence seed still requires admitted entropy. Authentication alone
//! never locks a clock or authorizes output.

use franken_clock::group::{MAX_TIMESTAMP_NS, ProbeRequest, ProbeResponse};

use super::peer::{
    AuthFailure, AuthProof, Authenticated, MAX_PEER_ID_LEN, PROOF_LEN, PeerAuthority, PeerId,
    PeerRole, ReplyAuthority, ReplySigner, RequestSigner,
};

pub const MAX_GROUP_LEN: usize = 64;
pub const REQUEST_MAGIC: [u8; 4] = *b"FFCQ";
pub const RESPONSE_MAGIC: [u8; 4] = *b"FFCS";
pub const VERSION: u8 = 1;

const AUTHORITY_LEN: usize = 5;
const AUTHORITY: usize = AUTHORITY_LEN + 1;
const REQUESTER_LEN: usize = AUTHORITY + MAX_PEER_ID_LEN;
const REQUESTER: usize = REQUESTER_LEN + 1;
const GROUP_LEN: usize = REQUESTER + MAX_PEER_ID_LEN;
const GROUP: usize = GROUP_LEN + 1;
const EPOCH: usize = GROUP + MAX_GROUP_LEN;
const LEADER: usize = EPOCH + 8;
const SEQUENCE: usize = LEADER + 8;
const T1: usize = SEQUENCE + 8;
const T2: usize = T1 + 8;
const T3: usize = T2 + 8;
const REQUEST_BODY_LEN: usize = T2;
const RESPONSE_BODY_LEN: usize = T3 + 8;
pub const REQUEST_LEN: usize = REQUEST_BODY_LEN + PROOF_LEN;
pub const RESPONSE_LEN: usize = RESPONSE_BODY_LEN + PROOF_LEN;

/// Errors contain no credentials, wire bytes or caller-provided labels. A
/// transport must silently drop unauthenticated exchanges, never answer these
/// diagnostic distinctions over the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClockExchangeError {
    #[error("clock datagram has the wrong exact length")]
    Length,
    #[error("clock datagram has the wrong message type")]
    Magic,
    #[error("unsupported clock exchange version")]
    Version,
    #[error("invalid clock peer identity")]
    Peer,
    #[error("invalid clock group identity")]
    Group,
    #[error("noncanonical clock label padding")]
    Padding,
    #[error("clock exchange timestamp is out of range or order")]
    Timestamp,
    #[error("clock exchange authentication failed: {0}")]
    Authentication(AuthFailure),
    #[error("clock peer is not an epoch-bound controller")]
    Scope,
    #[error("clock exchange differs from the provisioned binding")]
    Binding,
    #[error("clock peer admission changed since verification")]
    AdmissionChanged,
    #[error("clock peer signing key is unavailable")]
    Signing,
}

/// Validate a bounded opaque group label before it enters a wire field.
pub fn validate_group(group: &str) -> Result<(), ClockExchangeError> {
    if group.is_empty()
        || group.len() > MAX_GROUP_LEN
        || !group.bytes().all(|byte| (b'!'..=b'~').contains(&byte))
    {
        return Err(ClockExchangeError::Group);
    }
    Ok(())
}

/// Independently provisioned identity. Reading it from an untrusted packet is
/// not admission: verifiers compare the entire decoded value to the expected
/// binding supplied by the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockBinding {
    group: String,
    authority_peer: PeerId,
    requester: PeerId,
    epoch: u64,
    leader: u64,
}

impl ClockBinding {
    pub fn new(
        group: &str,
        authority_peer: PeerId,
        requester: PeerId,
        epoch: u64,
        leader: u64,
    ) -> Result<Self, ClockExchangeError> {
        validate_group(group)?;
        Ok(Self {
            group: group.to_owned(),
            authority_peer,
            requester,
            epoch,
            leader,
        })
    }

    #[must_use]
    pub fn group(&self) -> &str {
        &self.group
    }

    #[must_use]
    pub const fn peer(&self) -> &PeerId {
        &self.authority_peer
    }

    #[must_use]
    pub const fn requester(&self) -> &PeerId {
        &self.requester
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    #[must_use]
    pub const fn leader(&self) -> u64 {
        self.leader
    }
}

fn scope(auth: &Authenticated, peer: &PeerId, epoch: u64) -> Result<(), ClockExchangeError> {
    if &auth.peer != peer || auth.role != PeerRole::Controller || auth.bound_epoch != Some(epoch) {
        return Err(ClockExchangeError::Scope);
    }
    Ok(())
}

fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
}

fn get_u64(bytes: &[u8], at: usize) -> u64 {
    let mut number = [0; 8];
    number.copy_from_slice(&bytes[at..at + 8]);
    u64::from_be_bytes(number)
}

fn put_binding(bytes: &mut [u8], binding: &ClockBinding) {
    for (length_at, value_at, label) in [
        (AUTHORITY_LEN, AUTHORITY, binding.peer().as_str()),
        (REQUESTER_LEN, REQUESTER, binding.requester().as_str()),
        (GROUP_LEN, GROUP, binding.group()),
    ] {
        // Constructors bound these labels by 64; the backing array starts zeroed.
        bytes[length_at] = label.len() as u8;
        bytes[value_at..value_at + label.len()].copy_from_slice(label.as_bytes());
    }
    put_u64(bytes, EPOCH, binding.epoch());
    put_u64(bytes, LEADER, binding.leader());
}

fn label(
    bytes: &[u8],
    length_at: usize,
    value_at: usize,
    max: usize,
    error: ClockExchangeError,
) -> Result<&str, ClockExchangeError> {
    let length = usize::from(bytes[length_at]);
    if length == 0 || length > max {
        return Err(error);
    }
    if bytes[value_at + length..value_at + max]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(ClockExchangeError::Padding);
    }
    std::str::from_utf8(&bytes[value_at..value_at + length]).map_err(|_| error)
}

fn read_binding(bytes: &[u8]) -> Result<ClockBinding, ClockExchangeError> {
    let peer = label(
        bytes,
        AUTHORITY_LEN,
        AUTHORITY,
        MAX_PEER_ID_LEN,
        ClockExchangeError::Peer,
    )?;
    let requester = label(
        bytes,
        REQUESTER_LEN,
        REQUESTER,
        MAX_PEER_ID_LEN,
        ClockExchangeError::Peer,
    )?;
    let group = label(
        bytes,
        GROUP_LEN,
        GROUP,
        MAX_GROUP_LEN,
        ClockExchangeError::Group,
    )?;
    validate_group(group)?;
    ClockBinding::new(
        group,
        PeerId::parse(peer).map_err(|_| ClockExchangeError::Peer)?,
        PeerId::parse(requester).map_err(|_| ClockExchangeError::Peer)?,
        get_u64(bytes, EPOCH),
        get_u64(bytes, LEADER),
    )
}

fn header(bytes: &[u8], size: usize, magic: [u8; 4]) -> Result<(), ClockExchangeError> {
    if bytes.len() != size {
        return Err(ClockExchangeError::Length);
    }
    if bytes[..4] != magic {
        return Err(ClockExchangeError::Magic);
    }
    if bytes[4] != VERSION {
        return Err(ClockExchangeError::Version);
    }
    Ok(())
}

fn proof(bytes: &[u8], body: usize) -> AuthProof {
    // Every caller checked the exact datagram length before reaching this point.
    AuthProof::new(bytes[body..].to_vec()).expect("fixed clock authentication tag")
}

fn check_timestamps(t1: u64, t2: u64, t3: u64) -> Result<(), ClockExchangeError> {
    if t1 > MAX_TIMESTAMP_NS || t2 > MAX_TIMESTAMP_NS || t3 > MAX_TIMESTAMP_NS || t3 < t2 {
        return Err(ClockExchangeError::Timestamp);
    }
    Ok(())
}

/// Sign a member's probe without exposing its provisioned pairwise key. The
/// member directory names that key by `binding.peer()` (the coordinator).
/// The N03 owner supplies the actual outstanding request and samples t1.
pub fn encode_request<A: PeerAuthority + RequestSigner>(
    authority: &A,
    binding: &ClockBinding,
    request: ProbeRequest,
) -> Result<[u8; REQUEST_LEN], ClockExchangeError> {
    if request.epoch != binding.epoch() {
        return Err(ClockExchangeError::Binding);
    }
    check_timestamps(request.t1_local_ns, 0, 0)?;
    let mut bytes = [0; REQUEST_LEN];
    bytes[..4].copy_from_slice(&REQUEST_MAGIC);
    bytes[4] = VERSION;
    put_binding(&mut bytes, binding);
    put_u64(&mut bytes, SEQUENCE, request.seq);
    put_u64(&mut bytes, T1, request.t1_local_ns);
    let tag = authority
        .sign_request(binding.peer(), &bytes[..REQUEST_BODY_LEN])
        .ok_or(ClockExchangeError::Signing)?;
    if tag.as_bytes().len() != PROOF_LEN {
        return Err(ClockExchangeError::Signing);
    }
    let auth = authority
        .authenticate(binding.peer(), &bytes[..REQUEST_BODY_LEN], &tag)
        .map_err(ClockExchangeError::Authentication)?;
    scope(&auth, binding.peer(), binding.epoch())?;
    if !authority.is_current(&auth) {
        return Err(ClockExchangeError::AdmissionChanged);
    }
    bytes[REQUEST_BODY_LEN..].copy_from_slice(tag.as_bytes());
    Ok(bytes)
}

/// A request authenticated against the coordinator's current member admission.
/// Private fields and consuming response construction prevent a caller from
/// changing an echo or replacing identity after verification.
#[derive(Debug)]
pub struct VerifiedClockRequest {
    binding: ClockBinding,
    admission: Authenticated,
    wire: [u8; REQUEST_LEN],
}

/// Authenticate one exact request. The coordinator directory names the pairwise
/// key by `binding.requester()`. No response is produced on failure.
pub fn verify_request<A: PeerAuthority>(
    authority: &A,
    expected: &ClockBinding,
    bytes: &[u8],
) -> Result<VerifiedClockRequest, ClockExchangeError> {
    header(bytes, REQUEST_LEN, REQUEST_MAGIC)?;
    let binding = read_binding(bytes)?;
    let admission = authority
        .authenticate(
            binding.requester(),
            &bytes[..REQUEST_BODY_LEN],
            &proof(bytes, REQUEST_BODY_LEN),
        )
        .map_err(ClockExchangeError::Authentication)?;
    scope(&admission, binding.requester(), binding.epoch())?;
    if !authority.is_current(&admission) {
        return Err(ClockExchangeError::AdmissionChanged);
    }
    if &binding != expected {
        return Err(ClockExchangeError::Binding);
    }
    check_timestamps(get_u64(bytes, T1), 0, 0)?;
    let mut wire = [0; REQUEST_LEN];
    wire.copy_from_slice(bytes);
    Ok(VerifiedClockRequest {
        binding,
        admission,
        wire,
    })
}

/// Answer an authenticated request with caller-sampled coordinator times. The
/// original request is authenticated again against this actual signing owner;
/// a token obtained from another directory cannot authorize its key usage.
pub fn encode_response<A: PeerAuthority + ReplySigner>(
    authority: &A,
    request: VerifiedClockRequest,
    t2_group_ns: u64,
    t3_group_ns: u64,
) -> Result<[u8; RESPONSE_LEN], ClockExchangeError> {
    let current = verify_request(authority, &request.binding, &request.wire)?;
    if current.admission != request.admission {
        return Err(ClockExchangeError::AdmissionChanged);
    }
    check_timestamps(get_u64(&request.wire, T1), t2_group_ns, t3_group_ns)?;
    let mut bytes = [0; RESPONSE_LEN];
    bytes[..REQUEST_BODY_LEN].copy_from_slice(&request.wire[..REQUEST_BODY_LEN]);
    bytes[..4].copy_from_slice(&RESPONSE_MAGIC);
    put_u64(&mut bytes, T2, t2_group_ns);
    put_u64(&mut bytes, T3, t3_group_ns);
    let tag = authority
        .sign_reply(request.binding.requester(), &bytes[..RESPONSE_BODY_LEN])
        .ok_or(ClockExchangeError::Signing)?;
    if tag.as_bytes().len() != PROOF_LEN {
        return Err(ClockExchangeError::Signing);
    }
    if !authority.is_current(&request.admission) {
        return Err(ClockExchangeError::AdmissionChanged);
    }
    bytes[RESPONSE_BODY_LEN..].copy_from_slice(tag.as_bytes());
    Ok(bytes)
}

/// A verified response, retained without a public constructor or `Clone`.
/// Revalidation repeats cryptographic verification under the consumer's actual
/// directory. Matching peer labels and version numbers alone are insufficient.
#[derive(Debug)]
pub struct VerifiedClockResponse {
    binding: ClockBinding,
    admission: Authenticated,
    response: ProbeResponse,
    wire: [u8; RESPONSE_LEN],
}

impl VerifiedClockResponse {
    #[must_use]
    pub const fn response(&self) -> ProbeResponse {
        self.response
    }

    /// Check this immutable response against the current owner, binding, role,
    /// epoch, key and admission version before its clock estimator sees it.
    pub fn revalidate<A: ReplyAuthority>(
        &self,
        authority: &A,
        expected: &ClockBinding,
    ) -> Result<(), ClockExchangeError> {
        if &self.binding != expected {
            return Err(ClockExchangeError::Binding);
        }
        let current = verify_response(authority, expected, &self.wire)?;
        if current.admission != self.admission {
            return Err(ClockExchangeError::AdmissionChanged);
        }
        Ok(())
    }
}

/// Authenticate a coordinator response. Outstanding-request/replay checks stay
/// with N03, whose owner samples t4 after the token's final revalidation.
pub fn verify_response<A: ReplyAuthority>(
    authority: &A,
    expected: &ClockBinding,
    bytes: &[u8],
) -> Result<VerifiedClockResponse, ClockExchangeError> {
    header(bytes, RESPONSE_LEN, RESPONSE_MAGIC)?;
    let binding = read_binding(bytes)?;
    let admission = authority
        .authenticate_reply(
            binding.peer(),
            &bytes[..RESPONSE_BODY_LEN],
            &proof(bytes, RESPONSE_BODY_LEN),
        )
        .map_err(ClockExchangeError::Authentication)?;
    scope(&admission, binding.peer(), binding.epoch())?;
    if !authority.is_current(&admission) {
        return Err(ClockExchangeError::AdmissionChanged);
    }
    if &binding != expected {
        return Err(ClockExchangeError::Binding);
    }
    let response = ProbeResponse {
        epoch: binding.epoch(),
        leader: binding.leader(),
        seq: get_u64(bytes, SEQUENCE),
        t1_echo_ns: get_u64(bytes, T1),
        t2_group_ns: get_u64(bytes, T2),
        t3_group_ns: get_u64(bytes, T3),
    };
    check_timestamps(
        response.t1_echo_ns,
        response.t2_group_ns,
        response.t3_group_ns,
    )?;
    let mut wire = [0; RESPONSE_LEN];
    wire.copy_from_slice(bytes);
    Ok(VerifiedClockResponse {
        binding,
        admission,
        response,
        wire,
    })
}

#[cfg(test)]
mod tests;
