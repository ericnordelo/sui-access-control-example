/// Integration example: keep `AccessControl` as a standalone shared object and
/// bind protocol state to it by ID.
///
/// This pattern is useful when several protocol objects should share one
/// registry, or when governance wants to rotate a single auth object that
/// protects multiple modules. The tradeoff is that every privileged entrypoint
/// must be careful to validate that the caller supplied the expected registry.
///
/// The key integrator caveat is the `access_control_id` field below. Without
/// that binding, a caller could try to pass a different `AccessControl` object
/// that grants them the role they need.
module access_control_example::shared_registry_counter;

use openzeppelin_access::access_control;

#[error(code = 0)]
const EWrongAccessControl: vector<u8> = "Counter was paired with a different AccessControl";

const COUNTER_ADMIN_ROLE: vector<u8> = b"COUNTER_ADMIN_ROLE";
const INCREMENTER_ROLE: vector<u8> = b"INCREMENTER_ROLE";

/// Example protocol object protected by an external shared registry.
public struct GuardedCounter has key, store {
    id: UID,
    access_control_id: ID,
    value: u64,
}

/// Deploy both the standalone registry and the protocol object.
///
/// Integrator flow:
/// - configure role hierarchy while the deployer still holds
///   `DEFAULT_ADMIN_ROLE`;
/// - capture the registry ID in the protocol object before sharing it;
/// - share both objects so later transactions can pass them independently.
public fun deploy(default_admin_delay_ms: u64, ctx: &mut TxContext): (ID, ID) {
    let mut registry = access_control::new(default_admin_delay_ms, ctx);

    access_control::grant_role(&mut registry, COUNTER_ADMIN_ROLE, ctx.sender(), ctx);
    access_control::set_role_admin(
        &mut registry,
        INCREMENTER_ROLE,
        COUNTER_ADMIN_ROLE,
        ctx,
    );

    let registry_id = object::id(&registry);
    let counter = GuardedCounter {
        id: object::new(ctx),
        access_control_id: registry_id,
        value: 0,
    };
    let counter_id = object::id(&counter);

    transfer::public_share_object(registry);
    transfer::share_object(counter);
    (registry_id, counter_id)
}

/// Grant the day-to-day admin role for the counter.
public fun grant_counter_admin(
    registry: &mut access_control::AccessControl,
    account: address,
    ctx: &mut TxContext,
) {
    access_control::grant_role(registry, COUNTER_ADMIN_ROLE, account, ctx);
}

/// Grant the operator role for increment actions.
public fun grant_incrementer(
    registry: &mut access_control::AccessControl,
    account: address,
    ctx: &mut TxContext,
) {
    access_control::grant_role(registry, INCREMENTER_ROLE, account, ctx);
}

/// Role-gated business action using a standalone registry.
///
/// The ID check is the important part of this example. When the registry is not
/// embedded, integrators must reject a foreign registry before reading roles
/// from it.
public fun increment(
    counter: &mut GuardedCounter,
    registry: &access_control::AccessControl,
    amount: u64,
    ctx: &mut TxContext,
) {
    assert!(counter.access_control_id == object::id(registry), EWrongAccessControl);
    access_control::assert_role(registry, INCREMENTER_ROLE, ctx.sender());
    counter.value = counter.value + amount;
}

public fun value(counter: &GuardedCounter): u64 { counter.value }

public fun has_counter_admin_role(
    registry: &access_control::AccessControl,
    account: address,
): bool {
    access_control::has_role(registry, COUNTER_ADMIN_ROLE, account)
}

public fun has_incrementer_role(
    registry: &access_control::AccessControl,
    account: address,
): bool {
    access_control::has_role(registry, INCREMENTER_ROLE, account)
}
