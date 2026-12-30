//! 20261229T103957-ab2fc2/5
use kameo::actor::Spawn as _;
use logos_blockchain_zone_sdk::{
    core::{
        era::ForkDigest,
        mantle::{
            channel::{SlotTimeframe, SlotTimeout},
            ops::{
                Op,
                channel::{ChannelId, MsgId, VerifiedChannelKeys, config::ChannelConfigOp},
            },
            traits::Hashable as _,
            transactions::Ops,
        },
    },
    key_management_system_service::keys::Ed25519Key,
};
use sequencer_channel_signing_actor::{ChannelSigningActor, protocol::*};
use std::num::NonZero;

#[tokio::test]
async fn config_signatures_are_scoped_to_the_local_channel() {
    let own = Ed25519Key::from_bytes(&[9; 32]);
    let public = own.public_key();
    let actor = ChannelSigningActor::spawn(ChannelSigningActor::new(
        own,
        ChannelId::from([1; 32]),
        |_| None,
    ));
    let (out, mut rx) = tokio::sync::mpsc::channel(4);
    actor.ask(SetPublisher(out)).await.unwrap();
    let keys = vec![public, Ed25519Key::from_bytes(&[8; 32]).public_key()];
    let target = ConfigTarget {
        keys: keys.clone(),
        parent: MsgId::root(),
        posting_timeframe: 300,
        posting_timeout: 25,
        configuration_threshold: NonZero::<u16>::MIN,
        transfer_threshold: NonZero::<u16>::MIN,
    };
    actor
        .ask(ChannelView {
            live_keys: keys.clone(),
            required_signatures: 2,
            transfer_signatures: 2,
            target: Some(target),
        })
        .await
        .unwrap();
    for channel in [1u8, 2] {
        let op = ChannelConfigOp::new(
            ChannelId::from([channel; 32]),
            MsgId::root(),
            VerifiedChannelKeys::try_from(keys.clone()).unwrap(),
            SlotTimeframe::from(300u32),
            SlotTimeout::from(25u32),
            NonZero::<u16>::MIN,
            NonZero::<u16>::MIN,
        )
        .unwrap();
        let tx = Ops::new(ForkDigest::new([0; 32]), [Op::ChannelConfig(op)]);
        let hash = tx.hash().0;
        let wire = Wire::Draft(Draft { tx: Box::new(tx) });
        actor
            .ask(Wire::decode(&wire.encode()).unwrap())
            .await
            .unwrap();
        let signed = match rx.try_recv() {
            Ok(Wire::Signature(sig)) => {
                assert_eq!(sig.tx_hash, hash);
                public.verify(&hash, &sig.signature.signature).unwrap();
                true
            }
            Ok(_) => panic!("unexpected draft"),
            Err(_) => false,
        };
        assert_eq!(
            signed,
            channel == 1,
            "issued a valid config signature for channel {channel}"
        );
    }
}
