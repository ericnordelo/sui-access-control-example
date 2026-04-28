/// Integration example: embed `AccessControl` inside the protocol's main
/// shared object.
///
/// The OTW-driven singleton pattern. `init` consumes `EMBEDDED_TREASURY` (the
/// module's One-Time Witness) at publish time and produces the unique
/// `Treasury` for this publish. The library's two structural invariants then
/// give us:
///
/// 1. Exactly one `Treasury` per package publish (via OTW).
/// 2. Only roles defined here (`TreasuryAdminRole`, `TreasurerRole`,
///    `PauserRole`) can be registered in the embedded `AccessControl`
///    (via the same-module check on every write path).
///
/// Action functions (`spend`, `pause`, `unpause`) consume `&Auth<R>` directly.
/// No body checks, no ID pinning — the library's invariants make every
/// `Auth<R>` produced for this module unambiguously valid for this treasury.
///
/// Role management, auth issuance, and governance are not wrapped on this
/// type. PTBs reach the embedded registry via `borrow_access` /
/// `borrow_access_mut` and call `access_control::*` directly. References
/// from these getters propagate through PTB Move calls, so every library
/// function defined on `&AccessControl` or `&mut AccessControl` is directly
/// usable.
module access_control_example::embedded_treasury;

use openzeppelin_access::access_control::{Self, AccessControl, Auth};

// === Errors ===

#[error(code = 0)]
const EPaused: vector<u8> = b"Treasury operations are paused";

#[error(code = 1)]
const EInsufficientBalance: vector<u8> = b"Treasury balance is too low";

// === One-Time Witness ===

/// The module's OTW. Serves as the root role of the embedded `AccessControl`
/// — its uniqueness is what pins both the registry and the entire `Treasury`
/// to a per-publish singleton.
public struct EMBEDDED_TREASURY has drop {}

// === Role Types ===
//
// All defined in this module so the library's home-module check accepts them.
// Foreign role types (defined elsewhere) are rejected at every write path.

public struct TreasuryAdminRole {}
public struct TreasurerRole {}
public struct PauserRole {}

// === Constants ===

/// Production delay for root role transfer: 24 hours.
const DEFAULT_ADMIN_DELAY_MS: u64 = 24 * 60 * 60 * 1_000;

// === Protocol object ===

/// The singleton treasury for this publish. The `access` field is private;
/// callers reach it through `borrow_access` / `borrow_access_mut` and call
/// the library directly.
public struct Treasury has key, store {
    id: UID,
    access: AccessControl<EMBEDDED_TREASURY>,
    balance: u64,
    paused: bool,
}

// === Init ===

/// Publish-time constructor invoked by the VM exactly once per publish.
///
/// The publishing transaction's sender automatically becomes the root role
/// holder (set inside `access_control::new`). We immediately also grant them
/// `TreasuryAdminRole` so day-to-day ops don't require root, and wire the
/// hierarchy: `TreasurerRole` and `PauserRole` admin = `TreasuryAdminRole`.
fun init(otw: EMBEDDED_TREASURY, ctx: &mut TxContext) {
    let access = access_control::new(otw, DEFAULT_ADMIN_DELAY_MS, ctx);
    finish_deploy(access, ctx);
}

/// Internal helper shared between production `init` and the test entrypoint.
/// Takes a fully-constructed `AccessControl` and assembles + shares the
/// singleton `Treasury`.
fun finish_deploy(access: AccessControl<EMBEDDED_TREASURY>, ctx: &mut TxContext) {
    let mut treasury = Treasury {
        id: object::new(ctx),
        access,
        balance: 0,
        paused: false,
    };

    // Method-style; `_` for `RootRole` inferred from `treasury.access`'s type.
    treasury.access.grant_role<_, TreasuryAdminRole>(ctx.sender(), ctx);
    treasury.access.set_role_admin<_, TreasurerRole, TreasuryAdminRole>(ctx);
    treasury.access.set_role_admin<_, PauserRole, TreasuryAdminRole>(ctx);

    transfer::share_object(treasury);
}

// === Access getters ===

/// Read-only borrow of the embedded `AccessControl`. Use this to call
/// library queries (`has_role`, `get_role_admin`, `protected_root`, etc.) or
/// to mint `Auth<R>` via `access_control::new_auth<_, R>`.
public fun borrow_access(treasury: &Treasury): &AccessControl<EMBEDDED_TREASURY> {
    &treasury.access
}

/// Mutable borrow of the embedded `AccessControl`. Use this to call any
/// library write path (`grant_role`, `revoke_role`, `set_role_admin`,
/// `renounce_role`, `begin_default_admin_transfer`, etc.).
///
/// Exposing `&mut` is safe: the library's admin-role and home-module checks
/// gate every write; this getter just gives PTBs a way to reach the registry
/// when it lives behind a private field.
public fun borrow_access_mut(treasury: &mut Treasury): &mut AccessControl<EMBEDDED_TREASURY> {
    &mut treasury.access
}

// === Business Actions ===
//
// Each action takes `&Auth<R>` directly. The library's invariants guarantee
// the auth was minted by THIS treasury's registry against an account that
// genuinely holds `R`, so no body check on the auth is needed.

public fun deposit(treasury: &mut Treasury, amount: u64) {
    treasury.balance = treasury.balance + amount;
}

/// Spend from the treasury. Requires `Auth<TreasurerRole>`.
///
/// PTB pattern:
/// ```
/// let auth = access_control::new_auth<_, TreasurerRole>(
///     embedded_treasury::borrow_access(&treasury), ctx,
/// );
/// embedded_treasury::spend(&mut treasury, 40, &auth);
/// ```
public fun spend(treasury: &mut Treasury, amount: u64, _: &Auth<TreasurerRole>) {
    assert!(!treasury.paused, EPaused);
    assert!(treasury.balance >= amount, EInsufficientBalance);
    treasury.balance = treasury.balance - amount;
}

/// Pause the treasury. Requires `Auth<PauserRole>`.
public fun pause(treasury: &mut Treasury, _: &Auth<PauserRole>) {
    treasury.paused = true;
}

/// Resume the treasury. Requires `Auth<PauserRole>`.
public fun unpause(treasury: &mut Treasury, _: &Auth<PauserRole>) {
    treasury.paused = false;
}

// === Getters ===

public fun balance(treasury: &Treasury): u64 { treasury.balance }

public fun is_paused(treasury: &Treasury): bool { treasury.paused }

// === Test Entrypoint ===

/// Test-only deploy that mirrors the production `init`. Manually-constructed
/// OTW values pass `is_one_time_witness` in tests, so this just calls
/// `access_control::new` directly with a fresh `EMBEDDED_TREASURY {}`.
#[test_only]
public fun init_for_testing(delay_ms: u64, ctx: &mut TxContext) {
    let access = access_control::new(EMBEDDED_TREASURY {}, delay_ms, ctx);
    finish_deploy(access, ctx);
}
