/// Role-based access control for Sui Move protocols.
///
/// Provides an `AccessControl` object that stores role membership and admin-role
/// relationships. Protocols can deploy it in two ways:
///
/// **Option A — Standalone shared object (plug-and-play):**
/// ```move
/// let ac = access_control::new(86_400_000, ctx); // 24h admin delay
/// transfer::share_object(ac);
/// ```
///
/// **Option B — Embedded in protocol config (zero extra shared object):**
/// ```move
/// public struct Config has key { id: UID, ac: AccessControl, fee_rate: u64 }
/// ```
///
/// #### Role Identifiers
///
/// Roles are `vector<u8>` byte strings. Define them as constants in the consumer package:
/// ```move
/// const MINTER_ROLE: vector<u8> = b"MINTER_ROLE";
/// const PAUSER_ROLE: vector<u8> = b"PAUSER_ROLE";
/// ```
///
/// #### Role Admin Hierarchy
///
/// Every role has an admin role. Only members of the admin role can grant or revoke that
/// role. By default every role's admin is `DEFAULT_ADMIN_ROLE`. Use `set_role_admin` to
/// build custom hierarchies.
///
/// #### DEFAULT_ADMIN_ROLE
///
/// The root role. At most one address holds it at any time. Transfers go through a
/// two-step delayed flow (`begin_default_admin_transfer` / `accept_default_admin_transfer`)
/// rather than the regular `grant_role` / `revoke_role` path.
///
/// **Warning:** Renouncing `DEFAULT_ADMIN_ROLE` when you are the last holder makes the
/// registry permanently unmanageable. No role can be granted, revoked, or administered
/// after that point.
module openzeppelin_access::access_control;

use sui::clock::Clock;
use sui::event;
use sui::table::{Self, Table};
use sui::vec_set::{Self, VecSet};

// === Errors ===

/// Caller does not hold the required role.
#[error(code = 0)]
const EUnauthorized: vector<u8> = "Caller does not have the required role";

/// grant_role, revoke_role, or set_role_admin was called with DEFAULT_ADMIN_ROLE.
#[error(code = 1)]
const ECannotManageDefaultAdmin: vector<u8> =
    "Use begin_default_admin_transfer to change the default admin";

/// accept_default_admin_transfer or cancel_default_admin_transfer called with no pending transfer.
#[error(code = 2)]
const ENoPendingAdminTransfer: vector<u8> = "No pending default admin transfer";

/// accept_default_admin_transfer called by an address other than the pending new admin.
#[error(code = 3)]
const ENotPendingAdmin: vector<u8> = "Caller is not the pending admin";

/// accept_default_admin_transfer called before the configured delay has elapsed.
#[error(code = 4)]
const EDelayNotElapsed: vector<u8> = "Admin transfer delay has not elapsed";

/// renounce_role called with account != ctx.sender().
#[error(code = 5)]
const ECannotRenounceForOtherAccount: vector<u8> =
    "Can only renounce role for own account";

/// new() called with default_admin_delay_ms above MAX_DEFAULT_ADMIN_DELAY_MS.
#[error(code = 6)]
const EDelayTooLarge: vector<u8> = "Admin delay exceeds the maximum allowed value";

// === Constants ===

/// Root role. Every role whose admin has not been explicitly set defaults to this
/// role as its admin. DEFAULT_ADMIN_ROLE is always self-administering — its admin
/// cannot be changed via `set_role_admin`.
const DEFAULT_ADMIN_ROLE: vector<u8> = b"DEFAULT_ADMIN_ROLE";

/// Maximum value for `default_admin_delay_ms` passed to `new()`.
/// Value: 30 days in milliseconds.
const MAX_DEFAULT_ADMIN_DELAY_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

/// Central access control registry.
///
/// Create via `new()` then either share as a standalone object or embed in a
/// protocol's own shared config object.
public struct AccessControl has key, store {
    id: UID,
    /// Role membership and per-role admin mapping. Entries are created lazily on
    /// the first grant for each role.
    roles: Table<vector<u8>, RoleData>,
    /// Pending DEFAULT_ADMIN_ROLE transfer. `none` when no transfer is in progress.
    pending_default_admin: Option<PendingAdminTransfer>,
    /// Minimum delay (ms) that must elapse between scheduling and accepting a
    /// DEFAULT_ADMIN_ROLE transfer. Set at creation; cannot be changed afterward.
    default_admin_delay_ms: u64,
}

/// Per-role state: the set of current members and the role that administers it.
public struct RoleData has store {
    members: VecSet<address>,
    /// Defaults to DEFAULT_ADMIN_ROLE; changeable via `set_role_admin`.
    admin_role: vector<u8>,
}

/// Snapshot of a pending DEFAULT_ADMIN_ROLE transfer.
public struct PendingAdminTransfer has store, drop {
    new_admin: address,
    execute_after_ms: u64,
}

// === Events ===

/// Emitted when a role is granted to an account.
public struct RoleGranted has copy, drop {
    role: vector<u8>,
    account: address,
    sender: address,
}

/// Emitted when a role is revoked from an account (by admin or via renounce).
public struct RoleRevoked has copy, drop {
    role: vector<u8>,
    account: address,
    sender: address,
}

/// Emitted when a role's admin role is changed via `set_role_admin`.
public struct RoleAdminChanged has copy, drop {
    role: vector<u8>,
    previous_admin_role: vector<u8>,
    new_admin_role: vector<u8>,
}

/// Emitted when a DEFAULT_ADMIN_ROLE transfer is initiated or overwritten.
public struct DefaultAdminTransferScheduled has copy, drop {
    new_admin: address,
    execute_after_ms: u64,
}

/// Emitted when a pending DEFAULT_ADMIN_ROLE transfer is cancelled.
public struct DefaultAdminTransferCancelled has copy, drop {}

// === Constructor ===

/// Create a new `AccessControl` instance. The transaction sender automatically
/// receives `DEFAULT_ADMIN_ROLE`.
///
/// Caller chooses the deployment mode after receiving the value:
/// - `transfer::share_object(ac)` → standalone shared object
/// - assign to a struct field → embedded in protocol config
///
/// #### Parameters
/// - `default_admin_delay_ms`: Minimum delay before a scheduled default admin
///   transfer can be accepted. Pass `0` to disable the timelock.
/// - `ctx`: Transaction context.
///
/// #### Returns
/// - A new `AccessControl` instance.
///
/// #### Aborts
/// - `EDelayTooLarge` if `default_admin_delay_ms` exceeds `MAX_DEFAULT_ADMIN_DELAY_MS`.
public fun new(default_admin_delay_ms: u64, ctx: &mut TxContext): AccessControl {
    assert!(default_admin_delay_ms <= MAX_DEFAULT_ADMIN_DELAY_MS, EDelayTooLarge);

    let sender = ctx.sender();
    let mut ac = AccessControl {
        id: object::new(ctx),
        roles: table::new(ctx),
        pending_default_admin: option::none(),
        default_admin_delay_ms,
    };

    table::add(
        &mut ac.roles,
        DEFAULT_ADMIN_ROLE,
        RoleData {
            members: vec_set::singleton(sender),
            admin_role: DEFAULT_ADMIN_ROLE,
        },
    );

    event::emit(RoleGranted { role: DEFAULT_ADMIN_ROLE, account: sender, sender });

    ac
}

// === Role Queries ===

/// Returns `true` if `account` is a member of `role`.
///
/// #### Parameters
/// - `ac`: Access control instance.
/// - `role`: Role identifier.
/// - `account`: Address to check.
///
/// #### Returns
/// - `true` if `account` holds `role`, `false` otherwise.
public fun has_role(ac: &AccessControl, role: vector<u8>, account: address): bool {
    if (!table::contains(&ac.roles, role)) return false;
    vec_set::contains(&table::borrow(&ac.roles, role).members, &account)
}

/// Returns the admin role of `role`.
///
/// Returns `DEFAULT_ADMIN_ROLE` for any role that has no entry yet (never had
/// `grant_role` or `set_role_admin` called).
///
/// #### Parameters
/// - `ac`: Access control instance.
/// - `role`: Role identifier.
///
/// #### Returns
/// - The admin role of `role`.
public fun get_role_admin(ac: &AccessControl, role: vector<u8>): vector<u8> {
    if (!table::contains(&ac.roles, role)) return DEFAULT_ADMIN_ROLE;
    table::borrow(&ac.roles, role).admin_role
}

/// Aborts with `EUnauthorized` if `account` does not hold `role`.
///
/// This is the `onlyRole` modifier equivalent — place at the top of any
/// function that must be role-gated.
///
/// #### Parameters
/// - `ac`: Access control instance.
/// - `role`: Role identifier.
/// - `account`: Address to check.
///
/// #### Aborts
/// - `EUnauthorized` if `account` does not hold `role`.
public fun assert_role(ac: &AccessControl, role: vector<u8>, account: address) {
    assert!(has_role(ac, role, account), EUnauthorized);
}

// === Role Management ===

/// Grant `role` to `account`.
///
/// Caller must hold the admin role of `role`. Blocked on `DEFAULT_ADMIN_ROLE` —
/// use `begin_default_admin_transfer` instead. No-op (no abort, no event) if
/// `account` already holds `role`.
///
/// #### Parameters
/// - `ac`: Access control instance.
/// - `role`: Role to grant.
/// - `account`: Address to receive the role.
/// - `ctx`: Transaction context.
///
/// #### Aborts
/// - `ECannotManageDefaultAdmin` if `role` is `DEFAULT_ADMIN_ROLE`.
/// - `EUnauthorized` if the caller does not hold the admin role of `role`.
public fun grant_role(
    ac: &mut AccessControl,
    role: vector<u8>,
    account: address,
    ctx: &mut TxContext,
) {
    assert!(role != DEFAULT_ADMIN_ROLE, ECannotManageDefaultAdmin);
    assert!(has_role(ac, get_role_admin(ac, role), ctx.sender()), EUnauthorized);

    if (!table::contains(&ac.roles, role)) {
        table::add(
            &mut ac.roles,
            role,
            RoleData { members: vec_set::empty(), admin_role: DEFAULT_ADMIN_ROLE },
        );
    };

    let role_data = table::borrow_mut(&mut ac.roles, role);

    if (vec_set::contains(&role_data.members, &account)) return;

    vec_set::insert(&mut role_data.members, account);
    event::emit(RoleGranted { role, account, sender: ctx.sender() });
}

/// Revoke `role` from `account`.
///
/// Caller must hold the admin role of `role`. Blocked on `DEFAULT_ADMIN_ROLE` —
/// use `begin_default_admin_transfer` instead. No-op (no abort, no event) if
/// `account` does not hold `role`.
///
/// #### Parameters
/// - `ac`: Access control instance.
/// - `role`: Role to revoke.
/// - `account`: Address to lose the role.
/// - `ctx`: Transaction context.
///
/// #### Aborts
/// - `ECannotManageDefaultAdmin` if `role` is `DEFAULT_ADMIN_ROLE`.
/// - `EUnauthorized` if the caller does not hold the admin role of `role`.
public fun revoke_role(
    ac: &mut AccessControl,
    role: vector<u8>,
    account: address,
    ctx: &mut TxContext,
) {
    assert!(role != DEFAULT_ADMIN_ROLE, ECannotManageDefaultAdmin);
    assert!(has_role(ac, get_role_admin(ac, role), ctx.sender()), EUnauthorized);

    if (!table::contains(&ac.roles, role)) return;

    let role_data = table::borrow_mut(&mut ac.roles, role);

    if (!vec_set::contains(&role_data.members, &account)) return;

    vec_set::remove(&mut role_data.members, &account);
    event::emit(RoleRevoked { role, account, sender: ctx.sender() });
}

/// Voluntarily relinquish `role`. `account` must equal `ctx.sender()` —
/// explicit confirmation prevents accidental renouncement in programmatically
/// assembled PTBs.
///
/// Allowed on `DEFAULT_ADMIN_ROLE`. No-op (no abort, no event) if the caller
/// does not hold `role`.
///
/// **Warning:** Renouncing `DEFAULT_ADMIN_ROLE` when you are the last holder
/// makes this registry permanently unmanageable.
///
/// #### Parameters
/// - `ac`: Access control instance.
/// - `role`: Role to renounce.
/// - `account`: Must equal `ctx.sender()`.
/// - `ctx`: Transaction context.
///
/// #### Aborts
/// - `ECannotRenounceForOtherAccount` if `account != ctx.sender()`.
public fun renounce_role(
    ac: &mut AccessControl,
    role: vector<u8>,
    account: address,
    ctx: &mut TxContext,
) {
    assert!(account == ctx.sender(), ECannotRenounceForOtherAccount);

    if (!table::contains(&ac.roles, role)) return;

    let role_data = table::borrow_mut(&mut ac.roles, role);

    if (!vec_set::contains(&role_data.members, &account)) return;

    vec_set::remove(&mut role_data.members, &account);
    event::emit(RoleRevoked { role, account, sender: ctx.sender() });
}

/// Set the admin role of `role` to `admin_role`.
///
/// Caller must hold the current admin role of `role`. Blocked on
/// `DEFAULT_ADMIN_ROLE` — its admin is always itself and cannot be changed.
///
/// #### Parameters
/// - `ac`: Access control instance.
/// - `role`: Role whose admin is being changed.
/// - `admin_role`: New admin role.
/// - `ctx`: Transaction context.
///
/// #### Aborts
/// - `ECannotManageDefaultAdmin` if `role` is `DEFAULT_ADMIN_ROLE`.
/// - `EUnauthorized` if the caller does not hold the current admin role of `role`.
public fun set_role_admin(
    ac: &mut AccessControl,
    role: vector<u8>,
    admin_role: vector<u8>,
    ctx: &mut TxContext,
) {
    assert!(role != DEFAULT_ADMIN_ROLE, ECannotManageDefaultAdmin);
    let previous_admin_role = get_role_admin(ac, role);
    assert!(has_role(ac, previous_admin_role, ctx.sender()), EUnauthorized);

    if (!table::contains(&ac.roles, role)) {
        table::add(
            &mut ac.roles,
            role,
            RoleData { members: vec_set::empty(), admin_role },
        );
    } else {
        table::borrow_mut(&mut ac.roles, role).admin_role = admin_role;
    };

    event::emit(RoleAdminChanged { role, previous_admin_role, new_admin_role: admin_role });
}

// === Default Admin Transfer ===

/// Initiate a transfer of `DEFAULT_ADMIN_ROLE` to `new_admin`.
///
/// Caller must hold `DEFAULT_ADMIN_ROLE`. The transfer cannot be accepted until
/// `default_admin_delay_ms` has elapsed. If a pending transfer already exists it is
/// overwritten — the caller can correct a wrong recipient without first cancelling.
///
/// #### Parameters
/// - `ac`: Access control instance.
/// - `new_admin`: Address to receive `DEFAULT_ADMIN_ROLE` after delay.
/// - `clock`: Clock used to compute the execution deadline.
/// - `ctx`: Transaction context.
///
/// #### Aborts
/// - `EUnauthorized` if the caller does not hold `DEFAULT_ADMIN_ROLE`.
public fun begin_default_admin_transfer(
    ac: &mut AccessControl,
    new_admin: address,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert!(has_role(ac, DEFAULT_ADMIN_ROLE, ctx.sender()), EUnauthorized);

    let execute_after_ms = clock.timestamp_ms() + ac.default_admin_delay_ms;

    ac.pending_default_admin = option::some(PendingAdminTransfer { new_admin, execute_after_ms });

    event::emit(DefaultAdminTransferScheduled { new_admin, execute_after_ms });
}

/// Accept a pending `DEFAULT_ADMIN_ROLE` transfer.
///
/// Caller must be the `new_admin` recorded in the pending transfer, and the
/// configured delay must have elapsed. Atomically revokes `DEFAULT_ADMIN_ROLE`
/// from the previous holder and grants it to the caller.
///
/// #### Parameters
/// - `ac`: Access control instance.
/// - `clock`: Clock used to validate the delay.
/// - `ctx`: Transaction context.
///
/// #### Aborts
/// - `ENoPendingAdminTransfer` if no transfer is pending.
/// - `ENotPendingAdmin` if the caller is not the designated new admin.
/// - `EDelayNotElapsed` if the delay has not elapsed.
public fun accept_default_admin_transfer(
    ac: &mut AccessControl,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert!(ac.pending_default_admin.is_some(), ENoPendingAdminTransfer);

    let PendingAdminTransfer { new_admin, execute_after_ms } =
        option::extract(&mut ac.pending_default_admin);

    assert!(new_admin == ctx.sender(), ENotPendingAdmin);
    assert!(clock.timestamp_ms() >= execute_after_ms, EDelayNotElapsed);

    let sender = ctx.sender();

    // DEFAULT_ADMIN_ROLE has at most one holder; find and revoke atomically.
    let maybe_old_admin = {
        let keys = vec_set::keys(&table::borrow(&ac.roles, DEFAULT_ADMIN_ROLE).members);
        if (keys.is_empty()) option::none()
        else option::some(*keys.borrow(0))
    };

    if (maybe_old_admin.is_some()) {
        let old_admin = *option::borrow(&maybe_old_admin);
        vec_set::remove(
            &mut table::borrow_mut(&mut ac.roles, DEFAULT_ADMIN_ROLE).members,
            &old_admin,
        );
        event::emit(RoleRevoked { role: DEFAULT_ADMIN_ROLE, account: old_admin, sender });
    };

    vec_set::insert(
        &mut table::borrow_mut(&mut ac.roles, DEFAULT_ADMIN_ROLE).members,
        new_admin,
    );
    event::emit(RoleGranted { role: DEFAULT_ADMIN_ROLE, account: new_admin, sender });
}

/// Cancel a pending `DEFAULT_ADMIN_ROLE` transfer.
///
/// #### Parameters
/// - `ac`: Access control instance.
/// - `ctx`: Transaction context.
///
/// #### Aborts
/// - `ENoPendingAdminTransfer` if no transfer is pending.
/// - `EUnauthorized` if the caller does not hold `DEFAULT_ADMIN_ROLE`.
public fun cancel_default_admin_transfer(ac: &mut AccessControl, ctx: &mut TxContext) {
    assert!(ac.pending_default_admin.is_some(), ENoPendingAdminTransfer);
    assert!(has_role(ac, DEFAULT_ADMIN_ROLE, ctx.sender()), EUnauthorized);

    let _ = option::extract(&mut ac.pending_default_admin);

    event::emit(DefaultAdminTransferCancelled {});
}

// === Getters ===

/// Returns the DEFAULT_ADMIN_ROLE identifier.
public fun default_admin_role(): vector<u8> { DEFAULT_ADMIN_ROLE }

/// Returns the maximum allowed value for `default_admin_delay_ms`.
public fun max_default_admin_delay_ms(): u64 { MAX_DEFAULT_ADMIN_DELAY_MS }

/// Returns the configured minimum delay for DEFAULT_ADMIN_ROLE transfers.
public fun default_admin_delay_ms(ac: &AccessControl): u64 {
    ac.default_admin_delay_ms
}

/// Returns `true` if a DEFAULT_ADMIN_ROLE transfer is currently pending.
public fun has_pending_default_admin_transfer(ac: &AccessControl): bool {
    ac.pending_default_admin.is_some()
}

/// Returns the pending new admin address, or `none` if no transfer is pending.
public fun pending_default_admin_new_admin(ac: &AccessControl): Option<address> {
    if (ac.pending_default_admin.is_none()) return option::none();
    option::some(option::borrow(&ac.pending_default_admin).new_admin)
}

/// Returns the scheduled execution timestamp (ms) of the pending transfer,
/// or `none` if no transfer is pending.
public fun pending_default_admin_execute_after_ms(ac: &AccessControl): Option<u64> {
    if (ac.pending_default_admin.is_none()) return option::none();
    option::some(option::borrow(&ac.pending_default_admin).execute_after_ms)
}

#[test_only]
public fun test_new_role_granted(
    role: vector<u8>,
    account: address,
    sender: address,
): RoleGranted {
    RoleGranted { role, account, sender }
}

#[test_only]
public fun test_new_role_revoked(
    role: vector<u8>,
    account: address,
    sender: address,
): RoleRevoked {
    RoleRevoked { role, account, sender }
}

#[test_only]
public fun test_new_role_admin_changed(
    role: vector<u8>,
    previous_admin_role: vector<u8>,
    new_admin_role: vector<u8>,
): RoleAdminChanged {
    RoleAdminChanged { role, previous_admin_role, new_admin_role }
}

#[test_only]
public fun test_new_default_admin_transfer_scheduled(
    new_admin: address,
    execute_after_ms: u64,
): DefaultAdminTransferScheduled {
    DefaultAdminTransferScheduled { new_admin, execute_after_ms }
}

#[test_only]
public fun test_new_default_admin_transfer_cancelled(): DefaultAdminTransferCancelled {
    DefaultAdminTransferCancelled {}
}
