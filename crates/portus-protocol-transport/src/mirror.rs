//! Verified cross-org federation ledger pages and deterministic mirror replay (`FINDING-02`).

use chrono::Utc;
use portus_protocol_core::did::SigningKey;
use portus_protocol_core::contracts::{IntentPacket, IntentVerb, ResolvesToIntent};
use portus_protocol_core::signer::{sign_canonical_payload, verify_canonical_payload, verify_intent_packet_value};
use portus_protocol_core::validation::extract_org_from_state_uri;
use portus_protocol_daemon::{DaemonError, PacketProcessingOptions, StateDaemon};
use portus_protocol_storage::{
    MirroredStateRecord, StateObjectStatus, apply_state_patch, compute_state_digest,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Signed page of causal ledger packets exported by an authoritative node for peer mirroring.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerPage {
    pub state_uri: String,
    pub peer_did: String,
    pub owner_role_uri: String,
    pub from_version: u64,
    pub to_version: u64,
    pub state_digest: String,
    pub packets: Vec<IntentPacket>,
    pub signature: String,
}

/// Signs a `LedgerPage` with the authoritative node's root `SigningKey`.
///
/// # Errors
/// Returns `DaemonError::Validation` if canonicalization or signing fails.
pub fn sign_ledger_page(
    page: &LedgerPage,
    root_key: &SigningKey,
) -> Result<LedgerPage, DaemonError> {
    let mut val =
        serde_json::to_value(page).map_err(|e| DaemonError::Validation(e.to_string()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.remove("signature");
    }
    let sig = sign_canonical_payload(&val, root_key)
        .map_err(|e| DaemonError::Validation(e.to_string()))?;
    let mut signed = page.clone();
    signed.signature = sig;
    Ok(signed)
}

/// Verifies a `LedgerPage`'s ML-DSA-65 signature against `peer_public_key_or_did`.
#[must_use]
pub fn verify_ledger_page_signature(page: &LedgerPage, peer_public_key_or_did: &str) -> bool {
    let Ok(mut val) = serde_json::to_value(page) else {
        return false;
    };
    let Some(obj) = val.as_object_mut() else {
        return false;
    };
    obj.remove("signature");
    verify_canonical_payload(&val, &page.signature, peer_public_key_or_did)
}

/// Deterministically replays a sequence of `IntentPacket`s to compute `(status, materialized_state, state_digest)`,
/// honoring signed `resolves_to_intent` on `RESOLVE` packets (`FINDING-02`).
///
/// # Errors
/// Returns `DaemonError` if packet versions/parents are non-contiguous or signature/digest checks fail.
pub fn replay_ledger_packets(
    state_uri: &str,
    packets: &[IntentPacket],
    verify_packet_signatures: bool,
) -> Result<(StateObjectStatus, Map<String, Value>, String), DaemonError> {
    if packets.is_empty() {
        return Err(DaemonError::Validation(
            "LedgerPage must contain at least one packet.".to_owned(),
        ));
    }

    let mut materialized: Option<Map<String, Value>> = None;
    let mut status = StateObjectStatus::Negotiating;
    let mut expected_parent: Option<&str> = None;

    for (expected_version, pkt) in (1_u64..).zip(packets.iter()) {
        if pkt.state_context.state_uri != state_uri {
            return Err(DaemonError::Validation(format!(
                "Packet '{}' state_uri '{}' does not match LedgerPage state_uri '{state_uri}'.",
                pkt.packet_id, pkt.state_context.state_uri
            )));
        }
        if pkt.state_context.state_version != expected_version {
            return Err(DaemonError::Conflict(format!(
                "Non-contiguous state_version in LedgerPage: expected {expected_version}, got {}.",
                pkt.state_context.state_version
            )));
        }
        if pkt.state_context.parent_packet_id.as_deref() != expected_parent {
            return Err(DaemonError::Conflict(format!(
                "Causal parent mismatch in LedgerPage at packet '{}'.",
                pkt.packet_id
            )));
        }
        if verify_packet_signatures {
            let val = serde_json::to_value(pkt)
                .map_err(|e| DaemonError::Validation(e.to_string()))?;
            if !verify_intent_packet_value(&val, None) {
                return Err(DaemonError::Signature(format!(
                    "Packet '{}' in LedgerPage failed ML-DSA-65 signature verification.",
                    pkt.packet_id
                )));
            }
        }

        if !matches!(pkt.intent, IntentVerb::Query | IntentVerb::Reject) || materialized.is_none() {
            let next = apply_state_patch(
                materialized.as_ref(),
                pkt.payload.patch_op,
                &pkt.payload.data,
            );
            materialized = Some(next);
        }

        status = match pkt.intent {
            IntentVerb::Propose => StateObjectStatus::Negotiating,
            IntentVerb::Escalate => StateObjectStatus::Escalated,
            IntentVerb::Commit => StateObjectStatus::Committed,
            IntentVerb::Reject => StateObjectStatus::Rejected,
            IntentVerb::Query => status,
            IntentVerb::Resolve => match pkt.resolves_to_intent.unwrap_or(ResolvesToIntent::Commit)
            {
                ResolvesToIntent::Commit => StateObjectStatus::Committed,
                ResolvesToIntent::Propose => StateObjectStatus::Negotiating,
                ResolvesToIntent::Reject => StateObjectStatus::Rejected,
            },
        };

        expected_parent = Some(pkt.packet_id.as_str());
    }

    let final_state = materialized.unwrap_or_default();
    let digest = compute_state_digest(&final_state)?;
    Ok((status, final_state, digest))
}

/// Verifies and imports a committed/settled `LedgerPage` into `mirrored_states` + `mirrored_ledger`.
/// Enforces:
/// 1. Peer is `TRUSTED` with `mirror_grant == true` (unless `require_mirror_grant == false` in tests).
/// 2. Page signature matches the peer's pinned `root_public_key`.
/// 3. Deterministic replay (with `resolves_to_intent`) yields exact `page.state_digest`.
/// 4. Cross-state `packet_id` collision guard on `mirrored_ledger`.
///
/// # Errors
/// Returns `DaemonError` on trust, signature, digest mismatch, or collision failure.
pub fn import_committed_mirror_page(
    daemon: &StateDaemon,
    page: &LedgerPage,
    verify_packet_signatures: bool,
) -> Result<MirroredStateRecord, DaemonError> {
    let now_iso = Utc::now().to_rfc3339();
    let peer = daemon
        .peer_trust
        .get_peer(&page.peer_did)?
        .ok_or_else(|| {
            DaemonError::Trust(format!("Peer '{}' is not in peer_trust.", page.peer_did))
        })?;
    if peer.status != portus_protocol_core::contracts::PeerTrustStatus::Trusted
        || peer
            .expires_at
            .as_deref()
            .is_some_and(|exp| exp <= now_iso.as_str())
    {
        return Err(DaemonError::Trust(format!(
            "Peer '{}' is not currently trusted.",
            page.peer_did
        )));
    }
    if !peer.mirror_grant {
        return Err(DaemonError::Trust(format!(
            "Peer '{}' does not hold a mirror_grant.",
            page.peer_did
        )));
    }

    if !verify_ledger_page_signature(page, &peer.root_public_key) {
        return Err(DaemonError::Signature(format!(
            "LedgerPage signature verification failed for peer '{}'.",
            page.peer_did
        )));
    }

    let (status, materialized_state, computed_digest) =
        replay_ledger_packets(&page.state_uri, &page.packets, verify_packet_signatures)?;

    if computed_digest != page.state_digest {
        return Err(DaemonError::Conflict(format!(
            "LedgerPage state_digest mismatch on '{}': expected '{}', computed '{computed_digest}'.",
            page.state_uri, page.state_digest
        )));
    }

    let org_namespace = extract_org_from_state_uri(&page.state_uri).ok_or_else(|| {
        DaemonError::Validation(format!("Invalid state_uri '{}'.", page.state_uri))
    })?;
    let last_pkt = page
        .packets
        .last()
        .ok_or_else(|| DaemonError::Validation("Empty LedgerPage.".to_owned()))?;
    if page.from_version != 1 || page.to_version != last_pkt.state_context.state_version {
        return Err(DaemonError::Validation(format!(
            "LedgerPage version range ({}..={}) does not match replayed packets (1..={}).",
            page.from_version, page.to_version, last_pkt.state_context.state_version
        )));
    }
    if let Some(existing_mirror) = daemon.ledger.get_mirrored_state(&page.state_uri)?
        && last_pkt.state_context.state_version < existing_mirror.current_version
    {
        return Err(DaemonError::Conflict(format!(
            "Mirrored state rollback rejected on '{}': existing version {} > incoming {}.",
            page.state_uri, existing_mirror.current_version, last_pkt.state_context.state_version
        )));
    }

    let mirror = MirroredStateRecord {
        state_uri: page.state_uri.clone(),
        org_namespace,
        schema_uri: last_pkt.payload.schema_uri.clone(),
        owner_role_uri: page.owner_role_uri.clone(),
        peer_did: page.peer_did.clone(),
        current_version: last_pkt.state_context.state_version,
        status,
        materialized_state,
        last_packet_id: last_pkt.packet_id.clone(),
        state_digest: computed_digest,
        mirrored_at: now_iso,
    };

    daemon
        .ledger
        .upsert_mirrored_state_and_ledger(&mirror, &page.packets)?;
    Ok(mirror)
}

/// Imports proposal packets from a `LedgerPage` through the local `StateDaemon` pipeline.
///
/// # Errors
/// Returns `DaemonError` if any packet fails pipeline validation or ingestion.
pub fn import_proposal_page(
    daemon: &StateDaemon,
    page: &LedgerPage,
) -> Result<usize, DaemonError> {
    let mut imported = 0_usize;
    for pkt in &page.packets {
        if daemon.ledger.has_packet_id(&pkt.packet_id)? {
            continue;
        }
        daemon.process_packet(pkt, &PacketProcessingOptions::default())?;
        imported += 1;
    }
    Ok(imported)
}
