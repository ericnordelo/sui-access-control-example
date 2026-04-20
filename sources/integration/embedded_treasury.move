/// Integration example: embed `AccessControl` inside the protocol's main shared
/// object.
///
/// This is the most opinionated example in the package because it is the path
/// most integrators should start from:
/// - all business state and authorization state travel together,
/// - callers cannot accidentally pass the wrong access-control registry, and
/// - privileged flows only need one shared object in the PTB.
///
/// The intended integrator flow is:
/// 1. Create the protocol object and the embedded `AccessControl` registry in the
///    same initializer.
/// 2. While the deployer still holds `DEFAULT_ADMIN_ROLE`, define the role-admin
///    relationships for day-to-day roles.
/// 3. Grant one or more operational admin roles for daily work.
/// 4. Keep `DEFAULT_ADMIN_ROLE` for recovery / governance only, and move it with
///    the delayed transfer flow when governance is ready to take custody.
///
/// Caveats for integrators:
/// - Do not use `DEFAULT_ADMIN_ROLE` as the account that runs day-to-day actions.
///   It is intentionally harder to move and should stay reserved for break-glass
///   or governance operations.
/// - Do not call `grant_role` / `revoke_role` with `DEFAULT_ADMIN_ROLE`; always
///   expose wrapper functions around the library's delayed transfer flow instead.
/// - Set the role-admin hierarchy during initialization. If you defer that work
///   until after governance handoff, later migrations become more awkward because
///   the new default admin must bootstrap the whole operator tree from scratch.
module access_control_example::embedded_treasury;

use openzeppelin_access::access_control;
use sui::clock::Clock;

#[error(code = 0)]
const EPaused: vector<u8> = "Treasury operations are paused";

#[error(code = 1)]
const EInsufficientBalance: vector<u8> = "Treasury balance is too low";

/// Daily operator role. Holders can execute treasury spending actions.
const TREASURER_ROLE: vector<u8> = b"TREASURER_ROLE";

/// Emergency operator role. Holders can pause and unpause sensitive flows.
const PAUSER_ROLE: vector<u8> = b"PAUSER_ROLE";

/// Operational admin role for the treasury module. This is the role that should
/// usually manage `TREASURER_ROLE` and `PAUSER_ROLE` after deployment.
const TREASURY_ADMIN_ROLE: vector<u8> = b"TREASURY_ADMIN_ROLE";

/// Example protocol object that embeds the access-control registry.
///
/// The embedding pattern is valuable because the protocol can pass `&mut
/// treasury.access` directly into the library and does not need to trust a
/// separate shared object supplied by the caller.
public struct Treasury has key, store {
    id: UID,
    access: access_control::AccessControl,
    balance: u64,
    paused: bool,
}

/// Deploy the example treasury and share it.
///
/// Integrator flow:
/// - `access_control::new` gives the deployer `DEFAULT_ADMIN_ROLE`.
/// - before the object is shared, define the operational hierarchy;
/// - grant the deployer `TREASURY_ADMIN_ROLE` so daily role management can move
///   away from `DEFAULT_ADMIN_ROLE` immediately.
public fun deploy(default_admin_delay_ms: u64, ctx: &mut TxContext): ID {
    let mut treasury = Treasury {
        id: object::new(ctx),
        access: access_control::new(default_admin_delay_ms, ctx),
        balance: 0,
        paused: false,
    };

    // The deployer still holds DEFAULT_ADMIN_ROLE here, so this is the cleanest
    // place to define how future grants and revocations should work.
    access_control::grant_role(&mut treasury.access, TREASURY_ADMIN_ROLE, ctx.sender(), ctx);
    access_control::set_role_admin(
        &mut treasury.access,
        TREASURER_ROLE,
        TREASURY_ADMIN_ROLE,
        ctx,
    );
    access_control::set_role_admin(
        &mut treasury.access,
        PAUSER_ROLE,
        TREASURY_ADMIN_ROLE,
        ctx,
    );

    let treasury_id = object::id(&treasury);
    transfer::share_object(treasury);
    treasury_id
}

/// Grant the operational admin role.
///
/// This wrapper is meant to stay reserved for governance / default-admin
/// operators because `TREASURY_ADMIN_ROLE` itself is still administered by
/// `DEFAULT_ADMIN_ROLE`.
public fun grant_treasury_admin(
    treasury: &mut Treasury,
    account: address,
    ctx: &mut TxContext,
) {
    access_control::grant_role(&mut treasury.access, TREASURY_ADMIN_ROLE, account, ctx);
}

/// Grant the role that can execute business actions.
///
/// Integrators normally expose wrappers like this instead of giving callers raw
/// access to `grant_role`, so the public API stays aligned with protocol intent.
public fun grant_treasurer(
    treasury: &mut Treasury,
    account: address,
    ctx: &mut TxContext,
) {
    access_control::grant_role(&mut treasury.access, TREASURER_ROLE, account, ctx);
}

/// Grant the pause guardian role.
public fun grant_pauser(
    treasury: &mut Treasury,
    account: address,
    ctx: &mut TxContext,
) {
    access_control::grant_role(&mut treasury.access, PAUSER_ROLE, account, ctx);
}

/// Public business action with no role requirement.
///
/// The example uses a plain integer balance so the flow stays focused on the
/// authorization story instead of coin plumbing.
public fun deposit(treasury: &mut Treasury, amount: u64) {
    treasury.balance = treasury.balance + amount;
}

/// Role-gated business action.
///
/// Integrator pattern:
/// - check protocol-specific guards first (`paused`, inventory, etc.),
/// - then assert the role on the embedded registry,
/// - then execute the state change.
public fun spend(treasury: &mut Treasury, amount: u64, ctx: &mut TxContext) {
    assert!(!treasury.paused, EPaused);
    assert!(treasury.balance >= amount, EInsufficientBalance);
    access_control::assert_role(&treasury.access, TREASURER_ROLE, ctx.sender());
    treasury.balance = treasury.balance - amount;
}

/// Emergency stop. Expose this on the protocol object rather than on the raw
/// registry so integrators keep the pause semantics next to the paused state.
public fun pause(treasury: &mut Treasury, ctx: &mut TxContext) {
    access_control::assert_role(&treasury.access, PAUSER_ROLE, ctx.sender());
    treasury.paused = true;
}

/// Resume operations after an emergency pause.
public fun unpause(treasury: &mut Treasury, ctx: &mut TxContext) {
    access_control::assert_role(&treasury.access, PAUSER_ROLE, ctx.sender());
    treasury.paused = false;
}

/// Governance wrapper for the delayed default-admin handoff.
///
/// Integrators should expose this flow intentionally. Hiding it behind raw
/// library access makes it too easy for downstream callers to miss the
/// timelock semantics.
public fun begin_default_admin_transfer(
    treasury: &mut Treasury,
    new_admin: address,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    access_control::begin_default_admin_transfer(&mut treasury.access, new_admin, clock, ctx);
}

/// Accept the delayed default-admin handoff.
///
/// A common operational pattern is: governance accepts the handoff, grants or
/// confirms operational admin roles, and only then stops using
/// `DEFAULT_ADMIN_ROLE` for day-to-day actions.
public fun accept_default_admin_transfer(
    treasury: &mut Treasury,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    access_control::accept_default_admin_transfer(&mut treasury.access, clock, ctx);
}

public fun balance(treasury: &Treasury): u64 { treasury.balance }

public fun is_paused(treasury: &Treasury): bool { treasury.paused }

public fun has_pending_default_admin_transfer(treasury: &Treasury): bool {
    access_control::has_pending_default_admin_transfer(&treasury.access)
}

public fun has_treasury_admin_role(treasury: &Treasury, account: address): bool {
    access_control::has_role(&treasury.access, TREASURY_ADMIN_ROLE, account)
}

public fun has_treasurer_role(treasury: &Treasury, account: address): bool {
    access_control::has_role(&treasury.access, TREASURER_ROLE, account)
}

public fun has_pauser_role(treasury: &Treasury, account: address): bool {
    access_control::has_role(&treasury.access, PAUSER_ROLE, account)
}
