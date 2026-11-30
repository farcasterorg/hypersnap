//! Regression test: a verified commit certificate for a height above our current
//! height must be buffered and replayed when that height starts, instead of being
//! dropped. A validator that receives the certificate and value for H+2 while
//! still deciding H must decide H+2 promptly once it reaches it.
use informalsystems_malachitebft_core_consensus as core;
use informalsystems_malachitebft_core_consensus::{
    ConsensusMsg, Effect, Input, Params, ProposedValue, Resumable, Resume, State,
};
use malachitebft_core_types::{
    CommitCertificate, Height as HeightTrait, NilOrVal, Round, SigningProvider, SigningProviderExt,
    Validity, ValueOrigin, ValuePayload,
};
use malachitebft_metrics::{Metrics, Registry, SharedRegistry};
use malachitebft_test::utils::validators::make_validators;
use malachitebft_test::{
    Ed25519Provider, Height, PrivateKey, TestContext, Validator, ValidatorSet, Value, Vote,
};

/// Drive one consensus input, answering every effect the handler yields.
/// Returns the heights consensus decided on while processing this input.
fn process(
    state: &mut State<TestContext>,
    provider: &Ed25519Provider,
    validators: &ValidatorSet,
    metrics: &Metrics,
    decisions: &mut Vec<Height>,
    input: Input<TestContext>,
) {
    let result: Result<(), core::Error<TestContext>> = core::process!(
        input: input,
        state: state,
        metrics: metrics,
        with: effect => Ok::<_, String>(match effect {
            Effect::VerifyCertificate(certificate, validator_set, thresholds, resume) => {
                let valid = provider.verify_certificate(&certificate, &validator_set, thresholds);
                resume.resume_with(valid)
            }
            Effect::VerifySignature(signed, public_key, resume) => {
                let bytes = match &signed.message {
                    ConsensusMsg::Vote(vote) => vote.to_sign_bytes(),
                    ConsensusMsg::Proposal(proposal) => proposal.to_sign_bytes(),
                };
                let valid = provider.verify(&bytes, &signed.signature, &public_key);
                resume.resume_with(valid)
            }
            Effect::SignVote(vote, resume) => {
                resume.resume_with(provider.sign_vote(vote))
            }
            Effect::SignProposal(proposal, resume) => {
                resume.resume_with(provider.sign_proposal(proposal))
            }
            Effect::ExtendVote(_, _, _, resume) => resume.resume_with(None),
            Effect::GetValidatorSet(_, resume) => {
                resume.resume_with(Some(validators.clone()))
            }
            Effect::Decide(certificate, _, _) => {
                decisions.push(certificate.height);
                Resume::Continue
            }
            _ => Resume::Continue,
        })
    );
    result.expect("consensus handler failed");
}

/// A commit certificate for `value` at `height` round 0, precommits signed by
/// all given validators (2 of 2 voting power, above the quorum threshold).
fn commit_certificate(
    keys: &[PrivateKey],
    validators: &[Validator],
    height: Height,
    value: &Value,
) -> CommitCertificate<TestContext> {
    let round = Round::new(0);
    let precommits = keys
        .iter()
        .zip(validators)
        .map(|(key, validator)| {
            let vote = Vote::new_precommit(
                height,
                round,
                NilOrVal::Val(value.id()),
                validator.address.clone(),
            );
            Ed25519Provider::new(key.clone()).sign_vote(vote)
        })
        .collect();

    CommitCertificate::new(height, round, value.id(), precommits)
}

fn proposed_value(
    height: Height,
    value: Value,
    proposer: &Validator,
) -> ProposedValue<TestContext> {
    ProposedValue {
        height,
        round: Round::new(0),
        valid_round: Round::Nil,
        proposer: proposer.address.clone(),
        value,
        validity: Validity::Valid,
    }
}

#[test]
fn future_certificate_and_value_decide_when_the_height_starts() {
    let [(v1, sk1), (v2, sk2)] = make_validators([1, 1]);
    let validators = ValidatorSet::new(vec![v1.clone(), v2.clone()]);
    let all_validators = vec![v1.clone(), v2.clone()];
    let all_keys = vec![sk1.clone(), sk2.clone()];

    let height = Height::new(10);
    let future = height.increment_by(2);

    let provider = Ed25519Provider::new(sk1.clone());
    let mut state = State::new(
        TestContext::new(),
        Params {
            initial_height: height,
            initial_validator_set: validators.clone(),
            address: v1.address.clone(),
            threshold_params: Default::default(),
            value_payload: ValuePayload::ProposalAndParts,
            vote_sync_mode: Default::default(),
        },
    );

    let metrics = Metrics::register(&SharedRegistry::new(Registry::default(), None));
    let mut decisions = Vec::new();

    // Start at `height`.
    process(
        &mut state,
        &provider,
        &validators,
        &metrics,
        &mut decisions,
        Input::StartHeight(height, validators.clone()),
    );

    // Decide `height`: certificate first, then the value from sync.
    let value = Value::new(1);
    let certificate = commit_certificate(&all_keys, &all_validators, height, &value);
    process(
        &mut state,
        &provider,
        &validators,
        &metrics,
        &mut decisions,
        Input::CommitCertificate(certificate),
    );
    process(
        &mut state,
        &provider,
        &validators,
        &metrics,
        &mut decisions,
        Input::ProposedValue(proposed_value(height, value, &v1), ValueOrigin::Sync),
    );

    assert_eq!(
        decisions,
        vec![height],
        "precondition: the node must decide its current height"
    );

    // Walk up through the intermediate height without deciding on it.
    process(
        &mut state,
        &provider,
        &validators,
        &metrics,
        &mut decisions,
        Input::StartHeight(height.increment(), validators.clone()),
    );

    // While at `height + 1`, the certificate and value for `height + 2` arrive
    // from sync, ahead of us.
    let future_value = Value::new(2);
    let future_certificate = commit_certificate(&all_keys, &all_validators, future, &future_value);
    process(
        &mut state,
        &provider,
        &validators,
        &metrics,
        &mut decisions,
        Input::CommitCertificate(future_certificate),
    );
    process(
        &mut state,
        &provider,
        &validators,
        &metrics,
        &mut decisions,
        Input::ProposedValue(proposed_value(future, future_value, &v1), ValueOrigin::Sync),
    );

    // Start `height + 2`: the buffered certificate and value replay, pair up,
    // and the height must decide promptly.
    process(
        &mut state,
        &provider,
        &validators,
        &metrics,
        &mut decisions,
        Input::StartHeight(future, validators.clone()),
    );

    assert_eq!(
        decisions,
        vec![height, future],
        "the buffered certificate for {future} must be replayed and decide once that height starts"
    );
}
