#[test_only]
module access_control_example::usage_flows;

use access_control_example::embedded_treasury::{
    Self,
    Treasury,
    EMBEDDED_TREASURY,
    TreasuryAdminRole,
    TreasurerRole as ETreasurerRole,
    PauserRole as EPauserRole
};
use access_control_example::shared_registry_counter::{
    Self,
    GuardedCounter,
    SHARED_REGISTRY_COUNTER,
    CounterAdminRole,
    IncrementerRole
};
use openzeppelin_access::access_control::AccessControl;
use std::unit_test::assert_eq;
use sui::clock;
use sui::test_scenario;

// These tests read as scenario walkthroughs, not unit tests.
//
// The OTW-driven singleton pattern is exercised by calling each integration
// module's `init_for_testing` (which mirrors the production `init` the VM
// would run at publish time). After init there is exactly one `Treasury`
// (or one registry + one counter for the standalone case), reachable via
// `take_shared`.
//
// The two integrations differ only in registry placement:
//
// - Embedded treasury keeps `AccessControl` behind a private field. Tests
//   reach it via `embedded_treasury::borrow_access` / `borrow_access_mut`
//   and call library methods on the returned reference. PTBs use the same
//   getters.
// - Standalone counter shares the registry as its own object. Tests (and
//   PTBs) call library methods directly on the shared registry.
//
// All library calls use Move 2024 receiver syntax. Where the function has
// extra type parameters beyond the receiver-inferred `RootRole`, the call
// site uses `<_, R>` so `_` falls out of inference. Functions that have
// only `<RootRole>` (governance / pending-admin queries) need no explicit
// type args.
//
// Action functions consume `&Auth<R>` directly. The library's two structural
// invariants — singleton registry per module and home-module roles only —
// guarantee that any `Auth<R>` in scope is unforgeable in context.

// === Foreign role type for the Invariant 2 test ===
//
// Defined inside the test module on purpose. Its defining module is
// `usage_flows`, NOT `shared_registry_counter`, so attempts to use it in the
// counter's registry are rejected by the library's home-module check.

public struct ForeignRole {}

// === Embedded treasury: happy path ===

#[test]
fun embedded_treasury_walkthrough() {
    let deployer = @0xA;
    let ops_admin = @0xB;
    let treasurer = @0xC;
    let guardian = @0xD;
    let governance = @0xE;

    let mut scenario = test_scenario::begin(deployer);
    embedded_treasury::init_for_testing(10, scenario.ctx());

    // After init, the deployer holds the root role (EMBEDDED_TREASURY) AND
    // TreasuryAdminRole. They use TreasuryAdminRole once to elevate
    // ops_admin, then renounce their own copy so day-to-day sits with
    // ops_admin alone. Root stays with deployer for the eventual handoff.
    scenario.next_tx(deployer);
    let mut treasury = scenario.take_shared<Treasury>();
    embedded_treasury::borrow_access_mut(&mut treasury).grant_role<_, TreasuryAdminRole>(
        ops_admin,
        scenario.ctx(),
    );
    embedded_treasury::borrow_access_mut(&mut treasury).renounce_role<_, TreasuryAdminRole>(
        scenario.ctx().sender(),
        scenario.ctx(),
    );
    assert!(!embedded_treasury::borrow_access(&treasury).has_role<_, TreasuryAdminRole>(deployer));
    assert!(embedded_treasury::borrow_access(&treasury).has_role<_, TreasuryAdminRole>(ops_admin));
    test_scenario::return_shared(treasury);

    // Operational admin grants the business roles and seeds the balance.
    scenario.next_tx(ops_admin);
    let mut treasury = scenario.take_shared<Treasury>();
    embedded_treasury::borrow_access_mut(&mut treasury).grant_role<_, ETreasurerRole>(
        treasurer,
        scenario.ctx(),
    );
    embedded_treasury::borrow_access_mut(&mut treasury).grant_role<_, EPauserRole>(
        guardian,
        scenario.ctx(),
    );
    embedded_treasury::deposit(&mut treasury, 100);
    assert!(embedded_treasury::borrow_access(&treasury).has_role<_, ETreasurerRole>(treasurer));
    assert!(embedded_treasury::borrow_access(&treasury).has_role<_, EPauserRole>(guardian));
    assert_eq!(embedded_treasury::balance(&treasury), 100);
    test_scenario::return_shared(treasury);

    // Treasurer mints `Auth<TreasurerRole>` and spends. `spend` takes the
    // auth by reference with no further check — singleton-registry +
    // home-module invariants make the auth unforgeable in context.
    scenario.next_tx(treasurer);
    let mut treasury = scenario.take_shared<Treasury>();
    let treasurer_auth = embedded_treasury::borrow_access(&treasury).new_auth<
        _,
        ETreasurerRole,
    >(scenario.ctx());
    embedded_treasury::spend(&mut treasury, 40, &treasurer_auth);
    assert_eq!(embedded_treasury::balance(&treasury), 60);
    test_scenario::return_shared(treasury);

    // Guardian pauses, later unpauses. Same auth-witness pattern.
    scenario.next_tx(guardian);
    let mut treasury = scenario.take_shared<Treasury>();
    let pauser_auth = embedded_treasury::borrow_access(&treasury).new_auth<
        _,
        EPauserRole,
    >(scenario.ctx());
    embedded_treasury::pause(&mut treasury, &pauser_auth);
    assert!(embedded_treasury::is_paused(&treasury));
    test_scenario::return_shared(treasury);

    scenario.next_tx(guardian);
    let mut treasury = scenario.take_shared<Treasury>();
    let pauser_auth = embedded_treasury::borrow_access(&treasury).new_auth<
        _,
        EPauserRole,
    >(scenario.ctx());
    embedded_treasury::unpause(&mut treasury, &pauser_auth);
    assert!(!embedded_treasury::is_paused(&treasury));
    test_scenario::return_shared(treasury);

    // Governance handoff via the delayed root role transfer flow.
    scenario.next_tx(deployer);
    let mut treasury = scenario.take_shared<Treasury>();
    let mut clk = clock::create_for_testing(scenario.ctx());
    clk.set_for_testing(0);
    embedded_treasury::borrow_access_mut(&mut treasury).begin_default_admin_transfer(
        governance,
        &clk,
        scenario.ctx(),
    );
    assert!(embedded_treasury::borrow_access(&treasury).has_pending_default_admin_transfer());
    clock::destroy_for_testing(clk);
    test_scenario::return_shared(treasury);

    // After the delay, governance accepts and rotates the operator set:
    // grants itself TreasuryAdminRole and revokes the bootstrap ops_admin.
    scenario.next_tx(governance);
    let mut treasury = scenario.take_shared<Treasury>();
    let mut clk = clock::create_for_testing(scenario.ctx());
    clk.set_for_testing(10);
    embedded_treasury::borrow_access_mut(&mut treasury).accept_default_admin_transfer(
        &clk,
        scenario.ctx(),
    );
    embedded_treasury::borrow_access_mut(&mut treasury).grant_role<_, TreasuryAdminRole>(
        governance,
        scenario.ctx(),
    );
    embedded_treasury::borrow_access_mut(&mut treasury).revoke_role<_, TreasuryAdminRole>(
        ops_admin,
        scenario.ctx(),
    );
    assert!(embedded_treasury::borrow_access(&treasury).has_role<_, TreasuryAdminRole>(governance));
    assert!(!embedded_treasury::borrow_access(&treasury).has_role<_, TreasuryAdminRole>(ops_admin));
    assert!(embedded_treasury::borrow_access(&treasury).has_role<_, EMBEDDED_TREASURY>(governance));
    assert!(!embedded_treasury::borrow_access(&treasury).has_role<_, EMBEDDED_TREASURY>(deployer));
    clock::destroy_for_testing(clk);
    test_scenario::return_shared(treasury);

    scenario.end();
}

// === Embedded treasury: revoke and renounce ===

#[test]
fun embedded_treasury_revoke_and_renounce_flow() {
    let deployer = @0x31;
    let treasurer_a = @0x32;
    let treasurer_b = @0x33;
    let guardian = @0x34;

    let mut scenario = test_scenario::begin(deployer);
    embedded_treasury::init_for_testing(0, scenario.ctx());

    // Bootstrap: two treasurers, one pauser. Deployer has TreasuryAdminRole
    // from init.
    scenario.next_tx(deployer);
    let mut treasury = scenario.take_shared<Treasury>();
    embedded_treasury::borrow_access_mut(&mut treasury).grant_role<_, ETreasurerRole>(
        treasurer_a,
        scenario.ctx(),
    );
    embedded_treasury::borrow_access_mut(&mut treasury).grant_role<_, ETreasurerRole>(
        treasurer_b,
        scenario.ctx(),
    );
    embedded_treasury::borrow_access_mut(&mut treasury).grant_role<_, EPauserRole>(
        guardian,
        scenario.ctx(),
    );
    test_scenario::return_shared(treasury);

    // Admin revokes treasurer_a (e.g. compromised key rotation).
    scenario.next_tx(deployer);
    let mut treasury = scenario.take_shared<Treasury>();
    embedded_treasury::borrow_access_mut(&mut treasury).revoke_role<_, ETreasurerRole>(
        treasurer_a,
        scenario.ctx(),
    );
    assert!(!embedded_treasury::borrow_access(&treasury).has_role<_, ETreasurerRole>(treasurer_a));
    assert!(embedded_treasury::borrow_access(&treasury).has_role<_, ETreasurerRole>(treasurer_b));
    test_scenario::return_shared(treasury);

    // Guardian voluntarily steps down — no admin involvement needed.
    scenario.next_tx(guardian);
    let mut treasury = scenario.take_shared<Treasury>();
    embedded_treasury::borrow_access_mut(&mut treasury).renounce_role<_, EPauserRole>(
        scenario.ctx().sender(),
        scenario.ctx(),
    );
    assert!(!embedded_treasury::borrow_access(&treasury).has_role<_, EPauserRole>(guardian));
    test_scenario::return_shared(treasury);

    scenario.end();
}

// === Embedded treasury: cancelled admin transfer ===

#[test]
fun embedded_treasury_cancels_pending_admin_transfer() {
    let deployer = @0x41;
    let candidate = @0x42;

    let mut scenario = test_scenario::begin(deployer);
    embedded_treasury::init_for_testing(100, scenario.ctx());

    // Deployer schedules a transfer, then reconsiders and cancels before the
    // delay elapses. Root ownership stays with deployer.
    scenario.next_tx(deployer);
    let mut treasury = scenario.take_shared<Treasury>();
    let mut clk = clock::create_for_testing(scenario.ctx());
    clk.set_for_testing(0);
    embedded_treasury::borrow_access_mut(&mut treasury).begin_default_admin_transfer(
        candidate,
        &clk,
        scenario.ctx(),
    );
    assert!(embedded_treasury::borrow_access(&treasury).has_pending_default_admin_transfer());

    embedded_treasury::borrow_access_mut(
        &mut treasury,
    ).cancel_default_admin_transfer(scenario.ctx());
    assert!(!embedded_treasury::borrow_access(&treasury).has_pending_default_admin_transfer());
    assert!(embedded_treasury::borrow_access(&treasury).has_role<_, EMBEDDED_TREASURY>(deployer));
    clock::destroy_for_testing(clk);
    test_scenario::return_shared(treasury);

    scenario.end();
}

// === Standalone registry + counter: happy path ===

#[test]
fun standalone_registry_walkthrough() {
    let deployer = @0x11;
    let counter_admin = @0x12;
    let incrementer = @0x13;

    let mut scenario = test_scenario::begin(deployer);
    shared_registry_counter::init_for_testing(5, scenario.ctx());

    // Deployer holds root + CounterAdminRole from init. Delegate daily admin.
    scenario.next_tx(deployer);
    let mut registry = scenario.take_shared<AccessControl<SHARED_REGISTRY_COUNTER>>();
    registry.grant_role<_, CounterAdminRole>(counter_admin, scenario.ctx());
    assert!(registry.has_role<_, CounterAdminRole>(counter_admin));
    test_scenario::return_shared(registry);

    // Daily admin grants the narrow business role.
    scenario.next_tx(counter_admin);
    let mut registry = scenario.take_shared<AccessControl<SHARED_REGISTRY_COUNTER>>();
    registry.grant_role<_, IncrementerRole>(incrementer, scenario.ctx());
    assert!(registry.has_role<_, IncrementerRole>(incrementer));
    test_scenario::return_shared(registry);

    // Incrementer mints `Auth<IncrementerRole>` straight from the library.
    // `increment` takes only `&Auth<IncrementerRole>` and the counter — no
    // body check on the auth.
    scenario.next_tx(incrementer);
    let mut counter = scenario.take_shared<GuardedCounter>();
    let registry = scenario.take_shared<AccessControl<SHARED_REGISTRY_COUNTER>>();
    let auth = registry.new_auth<_, IncrementerRole>(scenario.ctx());
    shared_registry_counter::increment(&mut counter, 7, &auth);
    assert_eq!(shared_registry_counter::value(&counter), 7);
    test_scenario::return_shared(counter);
    test_scenario::return_shared(registry);

    scenario.end();
}

// === Library Invariant 2: foreign role types are rejected ===
//
// `ForeignRole` is defined in `usage_flows`, not in `shared_registry_counter`.
// `grant_role<_, ForeignRole>` must abort at the library's home-module check
// before any state is touched.

#[test, expected_failure(abort_code = openzeppelin_access::access_control::EForeignRole)]
fun rejects_foreign_role_type_on_grant() {
    let deployer = @0x51;
    let mut scenario = test_scenario::begin(deployer);
    shared_registry_counter::init_for_testing(0, scenario.ctx());

    scenario.next_tx(deployer);
    let mut registry = scenario.take_shared<AccessControl<SHARED_REGISTRY_COUNTER>>();
    registry.grant_role<_, ForeignRole>(deployer, scenario.ctx());
    test_scenario::return_shared(registry);
    scenario.end();
}

// === Library Invariant 2: new_auth rejects foreign role types ===
//
// Even the credential-minting path enforces the home-module check, so a
// caller can't ask the registry for an `Auth<ForeignRole>` and try to
// smuggle it elsewhere.

#[test, expected_failure(abort_code = openzeppelin_access::access_control::EForeignRole)]
fun rejects_foreign_role_type_on_new_auth() {
    let deployer = @0x61;
    let mut scenario = test_scenario::begin(deployer);
    shared_registry_counter::init_for_testing(0, scenario.ctx());

    scenario.next_tx(deployer);
    let registry = scenario.take_shared<AccessControl<SHARED_REGISTRY_COUNTER>>();
    let _auth = registry.new_auth<_, ForeignRole>(scenario.ctx());
    test_scenario::return_shared(registry);
    scenario.end();
}
