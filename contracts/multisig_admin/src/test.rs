#![cfg(test)]

use super::*;
use soroban_sdk::{testutils::Address as _, vec, Address, Env};

const INITIAL_TREASURY: i128 = 1_000_000;

/// A world with three distinct admin wallets and a registered multi-sig.
struct World<'a> {
    env: Env,
    a: Address,
    b: Address,
    c: Address,
    client: MultiSigAdminContractClient<'a>,
}

/// Register a fresh contract with admins {a, b, c} and the given threshold.
fn setup<'a>(threshold: u32) -> World<'a> {
    let env = Env::default();
    env.mock_all_auths();

    let a = Address::generate(&env);
    let b = Address::generate(&env);
    let c = Address::generate(&env);
    let signers = vec![&env, a.clone(), b.clone(), c.clone()];

    let id = env.register(MultiSigAdminContract, ());
    let client = MultiSigAdminContractClient::new(&env, &id);
    client.initialize(&signers, &threshold, &INITIAL_TREASURY);

    World { env, a, b, c, client }
}

// ── Initialization ──────────────────────────────────────────────────────────

#[test]
fn test_initialize_sets_admin_set_and_defaults() {
    let w = setup(2);
    assert_eq!(w.client.get_signers().len(), 3);
    assert_eq!(w.client.get_threshold(), 2);
    assert_eq!(w.client.get_interest_rate_bps(), 1_500);
    assert_eq!(w.client.get_treasury(), INITIAL_TREASURY);
    assert!(w.client.is_signer(&w.a));
    assert!(!w.client.is_signer(&Address::generate(&w.env)));
}

#[test]
#[should_panic(expected = "Threshold must be between 1 and signer count")]
fn test_initialize_rejects_threshold_above_signer_count() {
    let env = Env::default();
    env.mock_all_auths();
    let signers = vec![&env, Address::generate(&env), Address::generate(&env)];
    let id = env.register(MultiSigAdminContract, ());
    let client = MultiSigAdminContractClient::new(&env, &id);
    client.initialize(&signers, &3, &0); // threshold 3 > 2 signers
}

#[test]
#[should_panic(expected = "Duplicate signer in list")]
fn test_initialize_rejects_duplicate_signers() {
    let env = Env::default();
    env.mock_all_auths();
    let dup = Address::generate(&env);
    let signers = vec![&env, dup.clone(), dup.clone()];
    let id = env.register(MultiSigAdminContract, ());
    let client = MultiSigAdminContractClient::new(&env, &id);
    client.initialize(&signers, &1, &0);
}

// ── Happy-path M-of-N flows (distinct wallets sign in sequence) ──────────────

#[test]
fn test_quorum_reached_executes_interest_rate_change() {
    let w = setup(2);

    // Wallet A proposes (= approval #1), wallet B approves (= approval #2 = M).
    let id = w.client.propose(&w.a, &AdminAction::SetInterestRateBps(2_000));
    assert_eq!(id, 1);
    assert_eq!(w.client.get_proposal(&id).approvals.len(), 1);
    // Unchanged until executed.
    assert_eq!(w.client.get_interest_rate_bps(), 1_500);

    w.client.approve(&w.b, &id);
    assert_eq!(w.client.get_proposal(&id).approvals.len(), 2);

    w.client.execute(&id);
    assert_eq!(w.client.get_interest_rate_bps(), 2_000);
    assert!(w.client.get_proposal(&id).executed);
}

#[test]
fn test_add_pool_via_multisig() {
    let w = setup(2);
    let pool = Address::generate(&w.env);

    let id = w.client.propose(&w.a, &AdminAction::AddPool(pool.clone()));
    w.client.approve(&w.c, &id);
    w.client.execute(&id);

    let pools = w.client.get_pools();
    assert_eq!(pools.len(), 1);
    assert_eq!(pools.get(0).unwrap(), pool);
}

#[test]
fn test_withdraw_protocol_fees_via_multisig() {
    let w = setup(2);
    let recipient = Address::generate(&w.env);

    let id = w
        .client
        .propose(&w.a, &AdminAction::WithdrawProtocolFees(recipient, 600_000));
    w.client.approve(&w.b, &id);
    w.client.execute(&id);

    assert_eq!(w.client.get_treasury(), INITIAL_TREASURY - 600_000);
}

#[test]
fn test_three_of_three_requires_all_signers() {
    let w = setup(3);
    let id = w.client.propose(&w.a, &AdminAction::SetInterestRateBps(2_500));
    w.client.approve(&w.b, &id);
    w.client.approve(&w.c, &id);
    w.client.execute(&id);
    assert_eq!(w.client.get_interest_rate_bps(), 2_500);
}

// ── Threshold enforcement ────────────────────────────────────────────────────

#[test]
#[should_panic(expected = "Threshold not met")]
fn test_execute_below_threshold_rejected() {
    let w = setup(2);
    // Only the proposer has approved (1 of 2) — execution must be blocked.
    let id = w.client.propose(&w.a, &AdminAction::SetInterestRateBps(2_000));
    w.client.execute(&id);
}

#[test]
#[should_panic(expected = "Threshold not met")]
fn test_three_of_three_blocked_with_two_approvals() {
    let w = setup(3);
    let id = w.client.propose(&w.a, &AdminAction::SetInterestRateBps(2_000));
    w.client.approve(&w.b, &id); // 2 of 3 only
    w.client.execute(&id);
}

// ── Authorisation / signer-set integrity ─────────────────────────────────────

#[test]
#[should_panic(expected = "Caller is not an authorised admin signer")]
fn test_non_signer_cannot_propose() {
    let w = setup(2);
    let outsider = Address::generate(&w.env);
    w.client
        .propose(&outsider, &AdminAction::SetInterestRateBps(2_000));
}

#[test]
#[should_panic(expected = "Caller is not an authorised admin signer")]
fn test_non_signer_cannot_approve() {
    let w = setup(2);
    let outsider = Address::generate(&w.env);
    let id = w.client.propose(&w.a, &AdminAction::SetInterestRateBps(2_000));
    w.client.approve(&outsider, &id);
}

#[test]
#[should_panic(expected = "already approved")]
fn test_same_admin_cannot_approve_twice() {
    let w = setup(2);
    // Proposer already counts as approval #1; approving again must be rejected
    // so one wallet can never single-handedly satisfy the quorum.
    let id = w.client.propose(&w.a, &AdminAction::SetInterestRateBps(2_000));
    w.client.approve(&w.a, &id);
}

#[test]
#[should_panic(expected = "Proposal already executed")]
fn test_cannot_execute_twice() {
    let w = setup(2);
    let id = w.client.propose(&w.a, &AdminAction::SetInterestRateBps(2_000));
    w.client.approve(&w.b, &id);
    w.client.execute(&id);
    w.client.execute(&id);
}

// ── Action-specific guards ───────────────────────────────────────────────────

#[test]
#[should_panic(expected = "Interest rate exceeds maximum")]
fn test_interest_rate_cap_enforced_at_execution() {
    let w = setup(2);
    let id = w.client.propose(&w.a, &AdminAction::SetInterestRateBps(6_000)); // > 5000 cap
    w.client.approve(&w.b, &id);
    w.client.execute(&id);
}

#[test]
#[should_panic(expected = "Insufficient treasury balance")]
fn test_withdraw_more_than_treasury_rejected() {
    let w = setup(2);
    let recipient = Address::generate(&w.env);
    let id = w.client.propose(
        &w.a,
        &AdminAction::WithdrawProtocolFees(recipient, INITIAL_TREASURY + 1),
    );
    w.client.approve(&w.b, &id);
    w.client.execute(&id);
}

// ── Admin-set rotation (the actual "platform upgrade" control) ───────────────

#[test]
fn test_add_signer_via_multisig() {
    let w = setup(2);
    let d = Address::generate(&w.env);

    let id = w.client.propose(&w.a, &AdminAction::AddSigner(d.clone()));
    w.client.approve(&w.b, &id);
    w.client.execute(&id);

    assert_eq!(w.client.get_signers().len(), 4);
    assert!(w.client.is_signer(&d));
}

#[test]
fn test_set_threshold_via_multisig() {
    let w = setup(2);
    let id = w.client.propose(&w.a, &AdminAction::SetThreshold(3));
    w.client.approve(&w.b, &id);
    w.client.execute(&id);
    assert_eq!(w.client.get_threshold(), 3);
}

#[test]
#[should_panic(expected = "Cannot remove signer below threshold")]
fn test_remove_signer_cannot_break_threshold() {
    // 3-of-3: removing any signer would leave 2 < 3 → must be rejected.
    let w = setup(3);
    let id = w.client.propose(&w.a, &AdminAction::RemoveSigner(w.c.clone()));
    w.client.approve(&w.b, &id);
    w.client.approve(&w.c, &id);
    w.client.execute(&id);
}

#[test]
fn test_remove_signer_when_threshold_still_satisfiable() {
    // 2-of-3: removing one leaves 2 signers, still >= threshold 2.
    let w = setup(2);
    let id = w.client.propose(&w.a, &AdminAction::RemoveSigner(w.c.clone()));
    w.client.approve(&w.b, &id);
    w.client.execute(&id);

    assert_eq!(w.client.get_signers().len(), 2);
    assert!(!w.client.is_signer(&w.c));
}
