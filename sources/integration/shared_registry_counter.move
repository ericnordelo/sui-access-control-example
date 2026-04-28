/// Integration example: keep `AccessControl` as a separate shared object next
/// to the protected resource.
///
/// The OTW-driven singleton pattern applied to a two-object layout (registry
/// + counter). `init` consumes `SHARED_REGISTRY_COUNTER` (the module's OTW)
/// and produces both shared singletons in one go:
///
/// 1. The registry is uniquely typed `AccessControl<SHARED_REGISTRY_COUNTER>`
///    and cannot be duplicated (Invariant 1).
/// 2. The `GuardedCounter` is also created in `init` exactly once.
/// 3. `IncrementerRole` is defined here, so the library's same-module check
///    means it can only ever be registered in THE registry (Invariant 2).
///
/// PTBs interact with the library directly — there are no integration-level
/// management wrappers. The clean signatures (`access_control::grant_role<.., R>(&mut registry, ..)`,
/// `access_control::new_auth<.., R>(&registry, ..)`) are what the library
/// provides natively when both shared objects are reachable from the
/// transaction.
///
/// `increment` consumes `&Auth<IncrementerRole>` with no body check — the
/// library's invariants guarantee any such auth was minted by THE registry
/// against an account that genuinely holds the role, and `GuardedCounter` is
/// itself unique per publish, so there is no ambiguity about which counter
/// the auth applies to.
module access_control_example::shared_registry_counter;

use openzeppelin_access::access_control::{Self, AccessControl, Auth};

// === One-Time Witness ===

/// The module's OTW. Serves as the root role of the standalone registry,
/// pinning it to a per-publish singleton.
public struct SHARED_REGISTRY_COUNTER has drop {}

// === Role Types ===

public struct CounterAdminRole {}
public struct IncrementerRole {}

// === Constants ===

const DEFAULT_ADMIN_DELAY_MS: u64 = 24 * 60 * 60 * 1_000;

// === Protocol object ===

public struct GuardedCounter has key, store {
    id: UID,
    value: u64,
}

// === Init ===

/// Publish-time constructor invoked by the VM exactly once per publish.
///
/// The publishing tx's sender becomes the root role holder (set inside
/// `access_control::new`). We immediately also grant them `CounterAdminRole`
/// and wire `IncrementerRole`'s admin to `CounterAdminRole`.
fun init(otw: SHARED_REGISTRY_COUNTER, ctx: &mut TxContext) {
    let registry = access_control::new(otw, DEFAULT_ADMIN_DELAY_MS, ctx);
    finish_deploy(registry, ctx);
}

/// Internal helper shared between production `init` and the test entrypoint.
/// The lint suppression is safe: the `registry` argument is always freshly
/// produced by `access_control::new` in the same transaction (no caller
/// outside this module can construct one).
#[allow(lint(share_owned))]
fun finish_deploy(mut registry: AccessControl<SHARED_REGISTRY_COUNTER>, ctx: &mut TxContext) {
    registry.grant_role<_, CounterAdminRole>(ctx.sender(), ctx);
    registry.set_role_admin<_, IncrementerRole, CounterAdminRole>(ctx);

    let counter = GuardedCounter {
        id: object::new(ctx),
        value: 0,
    };

    transfer::public_share_object(registry);
    transfer::share_object(counter);
}

// === Business Action ===

/// Increment the counter. Requires `Auth<IncrementerRole>`.
///
/// No body check. `Auth<IncrementerRole>` can only have been minted by the
/// unique `AccessControl<SHARED_REGISTRY_COUNTER>` registry (Invariant 1) for
/// an account that genuinely held `IncrementerRole` (`new_auth` checks via
/// `assert_role`). Combined with `GuardedCounter` itself being a singleton,
/// the typed witness in the signature is sufficient authorization.
///
/// PTB pattern:
/// ```
/// let auth = access_control::new_auth<SHARED_REGISTRY_COUNTER, IncrementerRole>(
///     &registry, ctx,
/// );
/// shared_registry_counter::increment(&mut counter, 7, &auth);
/// ```
public fun increment(counter: &mut GuardedCounter, amount: u64, _: &Auth<IncrementerRole>) {
    counter.value = counter.value + amount;
}

// === Getters ===

public fun value(counter: &GuardedCounter): u64 { counter.value }

// === Test Entrypoint ===

/// Test-only deploy mirroring `init`. Manually-constructed OTW values pass
/// `is_one_time_witness` in tests, so this just calls `access_control::new`
/// directly with a fresh `SHARED_REGISTRY_COUNTER {}`.
#[test_only]
public fun init_for_testing(delay_ms: u64, ctx: &mut TxContext) {
    let registry = access_control::new(SHARED_REGISTRY_COUNTER {}, delay_ms, ctx);
    finish_deploy(registry, ctx);
}
