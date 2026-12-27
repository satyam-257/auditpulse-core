//! Sample Soroban smart contract demonstrating edge-case temporary vs. persistent
//! storage TTL extensions for AuditPulse testing.
//!
//! This contract contains intentional patterns to test the scanner's handling
//! of different storage types (persistent, temporary, instance) and TTL
//! extension patterns.
//!
//! Vulnerable functions access storage without extend_ttl.
//! Managed functions properly call extend_ttl or extend_ttl_to_threshold.

use soroban_sdk::{
    contract, contractimpl, contracttype, Address, Env, Symbol, storage::Threshold,
};

#[contracttype]
pub enum Tier {
    Persistent,
    Temporary,
    Instance,
}

#[contract]
pub struct StorageTtlEdgeCases;

#[contractimpl]
impl StorageTtlEdgeCases {
    /// Vulnerable: persistent storage write without extend_ttl.
    pub fn persistent_unmanaged(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        env.storage().persistent().set(&key, &value);
    }

    /// Clean: persistent storage write with extend_ttl.
    pub fn persistent_managed(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        let storage = env.storage().persistent();
        storage.set(&key, &value);
        storage.extend_ttl(&key, 100, 500);
    }

    /// Vulnerable: temporary storage write without extend_ttl.
    pub fn temporary_unmanaged(env: Env, key: Symbol, value: i128) {
        env.storage().temporary().set(&key, &value);
    }

    /// Clean: temporary storage with extend_ttl.
    pub fn temporary_managed(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        let temp = env.storage().temporary();
        temp.set(&key, &value);
        temp.extend_ttl(&key, 100, 500);
    }

    /// Vulnerable: instance storage read without extend_ttl.
    pub fn instance_read_unmanaged(env: Env, key: Symbol) -> i128 {
        env.storage().instance().get(&key).unwrap_or(0)
    }

    /// Clean: instance storage with extend_ttl_to_threshold.
    pub fn instance_managed(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        let storage = env.storage().instance();
        storage.set(&key, &value);
        storage.extend_ttl_to_threshold(&key, Threshold::Persistent);
    }

    /// Vulnerable: persistent storage read without extend_ttl (get then use).
    pub fn persistent_read_unmanaged(env: Env, key: Symbol) -> i128 {
        env.storage().persistent().get(&key).unwrap_or(0)
    }

    /// Clean: temporary storage with extend_ttl_to_threshold.
    pub fn temporary_threshold_managed(env: Env, admin: Address, key: Symbol, value: i128) {
        env.require_auth(&admin);
        let temp = env.storage().temporary();
        temp.set(&key, &value);
        temp.extend_ttl_to_threshold(&key, Threshold::Temporary);
    }
}
