//! Requests can use the current (`AddressV2`) or legacy (`Address`) address credentials.

use signbait::{
    run, run_with, Credentials, PriceCheck, RefuseAll, SignAll, Signer, TreeCheck, ALL,
};
use soroban_sdk::xdr::{Limits, ReadXdr, SorobanAuthorizationEntry, SorobanCredentials};

fn decode(text: &str) -> SorobanAuthorizationEntry {
    SorobanAuthorizationEntry::from_xdr_base64(text, Limits::none()).unwrap()
}

#[test]
fn current_credentials_are_the_default_and_legacy_selects_address() {
    for scenario in ALL {
        let default = scenario.request(0);
        let current = scenario.request_with(0, Credentials::Current);
        let legacy = scenario.request_with(0, Credentials::Legacy);
        assert_eq!(default, current, "{}", scenario.name);
        assert_ne!(current.entries, legacy.entries, "{}", scenario.name);
        for entry in &current.entries {
            assert!(
                matches!(decode(entry).credentials, SorobanCredentials::AddressV2(_)),
                "{}",
                scenario.name
            );
        }
        for entry in &legacy.entries {
            assert!(
                matches!(decode(entry).credentials, SorobanCredentials::Address(_)),
                "{}",
                scenario.name
            );
        }
    }
}

#[test]
fn every_scenario_gives_the_same_result_with_both_kinds_for_built_in_signers() {
    let mut signers: [&mut dyn Signer; 4] = [
        &mut SignAll,
        &mut RefuseAll,
        &mut PriceCheck,
        &mut TreeCheck,
    ];
    for signer in &mut signers {
        let current = run(*signer, ALL, &[0]);
        let legacy = run_with(*signer, ALL, &[0], Credentials::Legacy);
        let outcomes = |report: &signbait::Report| {
            report
                .trials
                .iter()
                .map(|trial| (trial.scenario.clone(), trial.outcome.clone(), trial.request))
                .collect::<Vec<_>>()
        };
        assert_eq!(outcomes(&current), outcomes(&legacy), "{}", signer.name());
    }
}
