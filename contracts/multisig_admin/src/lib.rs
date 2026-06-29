#![no_std]
//! TrustLend Multi-Sig Administration
//!
//! Replaces the single-admin point of failure for platform-configuration
//! operations with an M-of-N multi-signature scheme. Privileged actions — the
//! ones that change protocol economics, such as setting the interest-rate
//! table, whitelisting lending pools and withdrawing protocol fees, plus
//! rotating the admin set itself — can no longer be performed by a single key.
//!
//! Flow: an authorised signer `propose`s an action (which counts as the first
//! approval), other distinct signers `approve` it, and only once the approval
//! count reaches the threshold can anyone `execute` it. The collected approvals
//! *are* the authorisation, so execution is permissionless.

use soroban_sdk::{contract, contractimpl, contracttype, symbol_short, Address, Env, Vec};

// ─── Types ────────────────────────────────────────────────────────────────────

/// A privileged platform-configuration change requiring multi-sig approval.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdminAction {
    /// Set the platform interest rate (basis-points). Capped at `MAX_INTEREST_RATE_BPS`.
    SetInterestRateBps(u32),
    /// Whitelist a new lending pool address.
    AddPool(Address),
    /// Withdraw protocol fees: `(recipient, amount_in_stroops)`.
    WithdrawProtocolFees(Address, i128),
    /// Add a new authorised admin signer.
    AddSigner(Address),
    /// Remove an existing admin signer.
    RemoveSigner(Address),
    /// Change the M-of-N approval threshold.
    SetThreshold(u32),
}

/// A multi-sig proposal: an action plus the distinct signers that approved it.
#[contracttype]
#[derive(Clone)]
pub struct Proposal {
    pub id: u32,
    pub proposer: Address,
    pub action: AdminAction,
    /// Distinct admin signers that have approved (the proposer is the first).
    pub approvals: Vec<Address>,
    pub executed: bool,
}

/// Ledger storage keys.
#[contracttype]
pub enum DataKey {
    /// `Vec<Address>` of authorised admin signers.
    Signers,
    /// `u32` M-of-N approval threshold.
    Threshold,
    ProposalCount,
    Proposal(u32),
    // ── Platform configuration governed by the multi-sig ──
    InterestRateBps,
    Pools,
    Treasury,
}

/// Default platform interest rate until the admins change it (15.00 %).
const DEFAULT_INTEREST_RATE_BPS: u32 = 1_500;
/// Safety ceiling on the interest rate (50.00 %), even via a passed proposal.
const MAX_INTEREST_RATE_BPS: u32 = 5_000;

// ─── Contract ─────────────────────────────────────────────────────────────────

#[contract]
pub struct MultiSigAdminContract;

#[contractimpl]
impl MultiSigAdminContract {
    // ── Init ────────────────────────────────────────────────────────────────────

    /// Bootstrap the admin set. `signers` must be non-empty and unique, and the
    /// threshold must satisfy `1 <= threshold <= signers.len()`.
    pub fn initialize(env: Env, signers: Vec<Address>, threshold: u32, initial_treasury: i128) {
        if env.storage().instance().has(&DataKey::Signers) {
            panic!("Contract already initialised");
        }
        if signers.len() == 0 {
            panic!("Signers list cannot be empty");
        }
        if threshold == 0 || threshold > signers.len() {
            panic!("Threshold must be between 1 and signer count");
        }
        // Reject duplicate signers — a repeated key would weaken the M-of-N gate.
        for i in 0..signers.len() {
            let a = signers.get(i).unwrap();
            for j in (i + 1)..signers.len() {
                if a == signers.get(j).unwrap() {
                    panic!("Duplicate signer in list");
                }
            }
        }

        env.storage().instance().set(&DataKey::Signers, &signers);
        env.storage().instance().set(&DataKey::Threshold, &threshold);
        env.storage().instance().set(&DataKey::ProposalCount, &0u32);
        env.storage()
            .instance()
            .set(&DataKey::InterestRateBps, &DEFAULT_INTEREST_RATE_BPS);
        env.storage()
            .instance()
            .set(&DataKey::Pools, &Vec::<Address>::new(&env));
        env.storage().instance().set(&DataKey::Treasury, &initial_treasury);
    }

    // ── Proposal lifecycle ────────────────────────────────────────────────────

    /// An authorised signer proposes an action. The proposer's submission counts
    /// as the first approval.
    pub fn propose(env: Env, proposer: Address, action: AdminAction) -> u32 {
        proposer.require_auth();
        Self::assert_signer(&env, &proposer);

        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::ProposalCount)
            .unwrap_or(0);
        let id = count + 1;

        let mut approvals = Vec::new(&env);
        approvals.push_back(proposer.clone());

        let proposal = Proposal {
            id,
            proposer,
            action,
            approvals,
            executed: false,
        };
        env.storage().persistent().set(&DataKey::Proposal(id), &proposal);
        env.storage().instance().set(&DataKey::ProposalCount, &id);

        env.events()
            .publish((symbol_short!("msig"), symbol_short!("propose")), id);
        id
    }

    /// Another signer approves a pending proposal. One approval per distinct
    /// signer — a second approval from the same account is rejected so it can
    /// never reach the threshold alone.
    pub fn approve(env: Env, approver: Address, proposal_id: u32) {
        approver.require_auth();
        Self::assert_signer(&env, &approver);

        let mut proposal = Self::get_proposal(env.clone(), proposal_id);
        if proposal.executed {
            panic!("Proposal already executed");
        }
        if Self::vec_contains(&proposal.approvals, &approver) {
            panic!("Account has already approved");
        }

        proposal.approvals.push_back(approver.clone());
        env.storage()
            .persistent()
            .set(&DataKey::Proposal(proposal_id), &proposal);

        env.events().publish(
            (symbol_short!("msig"), symbol_short!("approve")),
            (proposal_id, approver),
        );
    }

    /// Execute a proposal once its distinct approvals reach the threshold.
    /// Permissionless: the collected signatures are the authorisation.
    pub fn execute(env: Env, proposal_id: u32) {
        let mut proposal = Self::get_proposal(env.clone(), proposal_id);
        if proposal.executed {
            panic!("Proposal already executed");
        }

        let threshold: u32 = env
            .storage()
            .instance()
            .get(&DataKey::Threshold)
            .expect("Contract not initialised");
        if proposal.approvals.len() < threshold {
            panic!("Threshold not met: not enough admin approvals");
        }

        Self::apply(&env, &proposal.action);

        proposal.executed = true;
        env.storage()
            .persistent()
            .set(&DataKey::Proposal(proposal_id), &proposal);

        env.events()
            .publish((symbol_short!("msig"), symbol_short!("execute")), proposal_id);
    }

    // ── Queries ───────────────────────────────────────────────────────────────

    pub fn get_signers(env: Env) -> Vec<Address> {
        env.storage()
            .instance()
            .get(&DataKey::Signers)
            .expect("Contract not initialised")
    }

    pub fn get_threshold(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::Threshold)
            .expect("Contract not initialised")
    }

    pub fn is_signer(env: Env, account: Address) -> bool {
        let signers: Vec<Address> = env
            .storage()
            .instance()
            .get(&DataKey::Signers)
            .unwrap_or(Vec::new(&env));
        Self::vec_contains(&signers, &account)
    }

    pub fn get_proposal(env: Env, proposal_id: u32) -> Proposal {
        env.storage()
            .persistent()
            .get(&DataKey::Proposal(proposal_id))
            .expect("Proposal not found")
    }

    pub fn get_proposal_count(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::ProposalCount)
            .unwrap_or(0)
    }

    pub fn get_interest_rate_bps(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::InterestRateBps)
            .unwrap_or(DEFAULT_INTEREST_RATE_BPS)
    }

    pub fn get_pools(env: Env) -> Vec<Address> {
        env.storage()
            .instance()
            .get(&DataKey::Pools)
            .unwrap_or(Vec::new(&env))
    }

    pub fn get_treasury(env: Env) -> i128 {
        env.storage().instance().get(&DataKey::Treasury).unwrap_or(0)
    }

    // ── Private helpers ─────────────────────────────────────────────────────────

    /// Apply a threshold-approved action to platform state. Validation that can
    /// only be checked against *current* state (rate cap, treasury balance,
    /// signer-set invariants) happens here, at execution time.
    fn apply(env: &Env, action: &AdminAction) {
        match action {
            AdminAction::SetInterestRateBps(bps) => {
                if *bps > MAX_INTEREST_RATE_BPS {
                    panic!("Interest rate exceeds maximum");
                }
                env.storage().instance().set(&DataKey::InterestRateBps, bps);
            }
            AdminAction::AddPool(pool) => {
                let mut pools: Vec<Address> =
                    env.storage().instance().get(&DataKey::Pools).unwrap_or(Vec::new(env));
                if Self::vec_contains(&pools, pool) {
                    panic!("Pool already approved");
                }
                pools.push_back(pool.clone());
                env.storage().instance().set(&DataKey::Pools, &pools);
            }
            AdminAction::WithdrawProtocolFees(recipient, amount) => {
                if *amount <= 0 {
                    panic!("Withdrawal amount must be positive");
                }
                let treasury: i128 = env.storage().instance().get(&DataKey::Treasury).unwrap_or(0);
                if treasury < *amount {
                    panic!("Insufficient treasury balance");
                }
                env.storage()
                    .instance()
                    .set(&DataKey::Treasury, &(treasury - amount));
                env.events().publish(
                    (symbol_short!("msig"), symbol_short!("payout")),
                    (recipient.clone(), *amount),
                );
            }
            AdminAction::AddSigner(new_signer) => {
                let mut signers = Self::load_signers(env);
                if Self::vec_contains(&signers, new_signer) {
                    panic!("Signer already exists");
                }
                signers.push_back(new_signer.clone());
                env.storage().instance().set(&DataKey::Signers, &signers);
            }
            AdminAction::RemoveSigner(old_signer) => {
                let signers = Self::load_signers(env);
                let threshold: u32 = env
                    .storage()
                    .instance()
                    .get(&DataKey::Threshold)
                    .expect("Contract not initialised");

                let mut next = Vec::new(env);
                let mut found = false;
                for s in signers.iter() {
                    if s == *old_signer {
                        found = true;
                    } else {
                        next.push_back(s);
                    }
                }
                if !found {
                    panic!("Signer not found");
                }
                // The threshold must remain satisfiable by the remaining signers.
                if next.len() < threshold {
                    panic!("Cannot remove signer below threshold");
                }
                env.storage().instance().set(&DataKey::Signers, &next);
            }
            AdminAction::SetThreshold(new_threshold) => {
                let signers = Self::load_signers(env);
                if *new_threshold == 0 || *new_threshold > signers.len() {
                    panic!("Threshold must be between 1 and signer count");
                }
                env.storage().instance().set(&DataKey::Threshold, new_threshold);
            }
        }
    }

    fn load_signers(env: &Env) -> Vec<Address> {
        env.storage()
            .instance()
            .get(&DataKey::Signers)
            .expect("Contract not initialised")
    }

    fn assert_signer(env: &Env, who: &Address) {
        let signers = Self::load_signers(env);
        if !Self::vec_contains(&signers, who) {
            panic!("Caller is not an authorised admin signer");
        }
    }

    fn vec_contains(v: &Vec<Address>, item: &Address) -> bool {
        for x in v.iter() {
            if x == *item {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod test;
