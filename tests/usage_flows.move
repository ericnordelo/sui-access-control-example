#[test_only]
module access_control_example::usage_flows;

use access_control_example::embedded_treasury;
use access_control_example::shared_registry_counter;
use openzeppelin_access::access_control;
use std::unit_test::assert_eq;
use sui::clock;
use sui::test_scenario;

/// These tests intentionally read like scenario walkthroughs.
///
/// They are not trying to re-test every `AccessControl` edge case. The library
/// package should do that in its own dedicated test suite. Here the goal is to
/// show other developers what integration code and transaction choreography are
/// expected to look like when they adopt the proposal.

#[test]
fun embedded_treasury_walkthrough() {
    let deployer = @0xA;
    let ops_admin = @0xB;
    let treasurer = @0xC;
    let guardian = @0xD;
    let governance = @0xE;

    let mut scenario = test_scenario::begin(deployer);
    let treasury_id = embedded_treasury::deploy(10, scenario.ctx());

    // The deployer uses DEFAULT_ADMIN_ROLE exactly once to delegate the daily
    // admin role, then future operator management can happen through
    // TREASURY_ADMIN_ROLE instead of the root role.
    scenario.next_tx(deployer);
    let mut treasury = scenario.take_shared_by_id<embedded_treasury::Treasury>(treasury_id);
    embedded_treasury::grant_treasury_admin(&mut treasury, ops_admin, scenario.ctx());
    test_scenario::return_shared(treasury);

    // The operational admin grants the roles the business logic actually needs.
    scenario.next_tx(ops_admin);
    let mut treasury = scenario.take_shared_by_id<embedded_treasury::Treasury>(treasury_id);
    embedded_treasury::grant_treasurer(&mut treasury, treasurer, scenario.ctx());
    embedded_treasury::grant_pauser(&mut treasury, guardian, scenario.ctx());
    embedded_treasury::deposit(&mut treasury, 100);
    assert!(embedded_treasury::has_treasurer_role(&treasury, treasurer));
    assert!(embedded_treasury::has_pauser_role(&treasury, guardian));
    assert_eq!(embedded_treasury::balance(&treasury), 100);
    test_scenario::return_shared(treasury);

    // The treasurer can now execute the business action without also holding the
    // default admin role.
    scenario.next_tx(treasurer);
    let mut treasury = scenario.take_shared_by_id<embedded_treasury::Treasury>(treasury_id);
    embedded_treasury::spend(&mut treasury, 40, scenario.ctx());
    assert_eq!(embedded_treasury::balance(&treasury), 60);
    test_scenario::return_shared(treasury);

    // The guardian can pause and unpause the module independently of the
    // treasurer.
    scenario.next_tx(guardian);
    let mut treasury = scenario.take_shared_by_id<embedded_treasury::Treasury>(treasury_id);
    embedded_treasury::pause(&mut treasury, scenario.ctx());
    assert!(embedded_treasury::is_paused(&treasury));
    test_scenario::return_shared(treasury);

    scenario.next_tx(guardian);
    let mut treasury = scenario.take_shared_by_id<embedded_treasury::Treasury>(treasury_id);
    embedded_treasury::unpause(&mut treasury, scenario.ctx());
    assert!(!embedded_treasury::is_paused(&treasury));
    test_scenario::return_shared(treasury);

    // Governance handoff uses the delayed default-admin flow rather than the
    // regular grant/revoke API.
    scenario.next_tx(deployer);
    let mut treasury = scenario.take_shared_by_id<embedded_treasury::Treasury>(treasury_id);
    let mut clk = clock::create_for_testing(scenario.ctx());
    clk.set_for_testing(0);
    embedded_treasury::begin_default_admin_transfer(
        &mut treasury,
        governance,
        &clk,
        scenario.ctx(),
    );
    assert!(embedded_treasury::has_pending_default_admin_transfer(&treasury));
    clock::destroy_for_testing(clk);
    test_scenario::return_shared(treasury);

    // After the delay, governance accepts the handoff and can keep shaping the
    // operator tree from the root role.
    scenario.next_tx(governance);
    let mut treasury = scenario.take_shared_by_id<embedded_treasury::Treasury>(treasury_id);
    let mut clk = clock::create_for_testing(scenario.ctx());
    clk.set_for_testing(10);
    embedded_treasury::accept_default_admin_transfer(&mut treasury, &clk, scenario.ctx());
    embedded_treasury::grant_treasury_admin(&mut treasury, governance, scenario.ctx());
    assert!(embedded_treasury::has_treasury_admin_role(&treasury, governance));
    clock::destroy_for_testing(clk);
    test_scenario::return_shared(treasury);

    scenario.end();
}

#[test]
fun standalone_registry_walkthrough() {
    let deployer = @0x11;
    let counter_admin = @0x12;
    let incrementer = @0x13;

    let mut scenario = test_scenario::begin(deployer);
    let (registry_id, counter_id) = shared_registry_counter::deploy(5, scenario.ctx());

    // Root admin delegates daily admin to a separate account.
    scenario.next_tx(deployer);
    let mut registry = scenario.take_shared_by_id<access_control::AccessControl>(registry_id);
    shared_registry_counter::grant_counter_admin(&mut registry, counter_admin, scenario.ctx());
    assert!(shared_registry_counter::has_counter_admin_role(&registry, counter_admin));
    test_scenario::return_shared(registry);

    // Daily admin grants the narrow business role.
    scenario.next_tx(counter_admin);
    let mut registry = scenario.take_shared_by_id<access_control::AccessControl>(registry_id);
    shared_registry_counter::grant_incrementer(&mut registry, incrementer, scenario.ctx());
    assert!(shared_registry_counter::has_incrementer_role(&registry, incrementer));
    test_scenario::return_shared(registry);

    // The business object and the registry travel as two independent shared
    // objects, so the counter validates that the supplied registry matches the
    // ID it was deployed with.
    scenario.next_tx(incrementer);
    let mut counter = scenario.take_shared_by_id<shared_registry_counter::GuardedCounter>(
        counter_id,
    );
    let registry = scenario.take_shared_by_id<access_control::AccessControl>(registry_id);
    shared_registry_counter::increment(&mut counter, &registry, 7, scenario.ctx());
    assert_eq!(shared_registry_counter::value(&counter), 7);
    test_scenario::return_shared(counter);
    test_scenario::return_shared(registry);

    scenario.end();
}

#[test, expected_failure(abort_code = shared_registry_counter::EWrongAccessControl)]
fun standalone_registry_rejects_foreign_registry() {
    let deployer = @0x21;
    let incrementer = @0x22;

    let mut scenario = test_scenario::begin(deployer);

    let (first_registry_id, counter_id) = shared_registry_counter::deploy(0, scenario.ctx());

    let (second_registry_id, _unused_counter_id) = shared_registry_counter::deploy(
        0,
        scenario.ctx(),
    );

    scenario.next_tx(deployer);
    let mut registry = scenario.take_shared_by_id<access_control::AccessControl>(first_registry_id);
    shared_registry_counter::grant_incrementer(&mut registry, incrementer, scenario.ctx());
    test_scenario::return_shared(registry);

    // This is the caveat the standalone pattern must defend against: the caller
    // tries to present a different registry than the one the protocol object was
    // paired with at deployment time.
    scenario.next_tx(incrementer);
    let mut counter = scenario.take_shared_by_id<shared_registry_counter::GuardedCounter>(
        counter_id,
    );
    let wrong_registry = scenario.take_shared_by_id<access_control::AccessControl>(
        second_registry_id,
    );
    shared_registry_counter::increment(&mut counter, &wrong_registry, 1, scenario.ctx());
    test_scenario::return_shared(counter);
    test_scenario::return_shared(wrong_registry);
    scenario.end();
}
