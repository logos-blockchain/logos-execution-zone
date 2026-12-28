Feature: Sequencer registration

  # Node-level (L3) coverage of the amount a first Stake moves: the happy
  # path, the minimum-stake boundary from both sides, a funding account that
  # cannot cover the amount, and a donation that reaches the ownership
  # account before the first Stake. Every scenario runs against a deployed
  # LEZ stack: transactions are signed and submitted through the scenario
  # wallet, executed by the real sequencer, and every assertion reads state
  # back through the sequencer's RPC API. The @P-NN tags are stable case ids.
  #
  # The account list a Stake names is covered by stake_account_validation.feature
  # and the instruction bytes and call path by stake_instruction_validation.feature.
  #
  # Rejection semantics at node level: a Stake pays a fee like any other
  # transaction, so one the program rejects is still included, as a revert
  # that charges its payer and advances its signers' nonces, and nothing
  # else. Rejection scenarios therefore assert a failed receipt that paid a
  # fee plus accounts that keep their state; the expected in-program reason
  # is kept as a comment on each scenario and stays pinned by
  # sequencer_core's unit tests.
  #
  # Fees are paid by a genesis supply account that co-signs each submission,
  # so the funding account holds, and moves, only the amounts a scenario
  # names.
  #
  # Registration cases not yet covered here:
  # - G-01..G-03 exercise genesis builders private to sequencer_core, where
  #   G-01 and G-02 are already covered

  Background:
    Given a LEZ stack with fast blocks, configured public accounts and three founding sequencers
    And the sequencer_stake config account is at the default minimum stake
    And a sequencer key with no config entry
    And a default-owned, unclaimed ownership account for the sequencer key
    And a funding account holding "ten times the minimum stake"
    And chain waits give up after 60 blocks

  @stake_registration_ci @P-01 @P0 @L3
  # Mirrors the registration leg of tests/sequencer_stake_demo.rs,
  # additionally asserting the config entry and both balance deltas.
  Scenario: Happy-path registration
    When a Stake of "twice the minimum stake" is submitted
    Then the stake transaction is accepted
    And the config entry tracks the staked amount with no pending unstake
    And the config entry points at the ownership account
    And the ownership account is claimed by sequencer_stake backing the sequencer key
    And the funds account balance increased by the staked amount
    And the funding account balance decreased by the staked amount

  @stake_registration_ci @P-02 @P0 @L3
  # In-program reason: "an initial stake must already meet the minimum".
  Scenario: Registration one below the minimum is rejected
    When a Stake of "one below the minimum stake" is submitted
    Then the stake transaction is included as a charged revert
    And the ownership account is not claimed
    And the config has no entry for the sequencer key
    And the config, funding and ownership accounts keep their pre-submission state

  @stake_registration_ci @P-03 @P0 @L3
  # The boundary is ≥ and genesis relies on it.
  Scenario: Registration at exactly the minimum is accepted
    When a Stake of "the minimum stake" is submitted
    Then the stake transaction is accepted
    And the config entry tracks the staked amount with no pending unstake

  @stake_registration_ci @P-25 @P0 @L3
  # In-program reason: the native transfer Stake sends fails on the
  # funding balance, so the whole transaction reverts atomically. The most
  # common real-world rejection on the stake-in walk.
  Scenario: Funding account holds less than the amount
    Given a funding account holding "one below the minimum stake"
    When a Stake of "the minimum stake" is submitted
    Then the stake transaction is included as a charged revert
    And the ownership account is not claimed
    And the config has no entry for the sequencer key
    And the config, funding and ownership accounts keep their pre-submission state

  @stake_registration_ci @P-23 @P1 @L3
  # The plan expects a donation made before the first Stake to be absorbed
  # into the stake (expected_balance_after = donation + amount). Two dev
  # changes move the goalposts: a credit lands on the native actor state and
  # leaves the stake actor state empty, so the first Stake still claims the account; and the stake
  # is custodied in the funds PDA, so the donation stays on the ownership account and the
  # entry tracks only the staked amount. Revisit with the plan's §15.8
  # decision.
  Scenario: A donation to the unclaimed ownership account stays outside the first Stake
    When a donation of 25 to the unclaimed ownership account is submitted
    Then the donation transaction is accepted
    And the ownership account is not claimed
    And the ownership account balance increased by the donated amount
    And the config and funding accounts are unchanged
    When a Stake of "twice the minimum stake" is submitted
    Then the stake transaction is accepted
    And the config entry tracks the staked amount with no pending unstake
    And the ownership account is claimed by sequencer_stake backing the sequencer key
    And the funds account balance increased by the staked amount
    And the ownership account balance is unchanged
