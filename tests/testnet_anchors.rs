//! The testnet anchors (`validate::ANCHORS_TESTNET`) are real blocks of the
//! testnet: each id is rebuilt here from the header a node's explorer showed
//! for it when the release was prepared, and that header carries the work
//! its difficulty demands. A mistyped character in an anchor would make every
//! node refuse the real chain at that height; this test refuses it first.

use q21_core::block::BlockHeader;
use q21_core::hash::Hash256;
use q21_core::pow::{PowEngine, Q21Pow};
use q21_core::validate;
use q21_core::Network;

fn h(s: &str) -> Hash256 {
    Hash256::from_hex(s).expect("hex")
}

/// The headers of the anchored blocks, field by field as `getblockheader`
/// gave them on the France entry point (blocks 2,500 and 5,000 also read on
/// a wallet's own explorer, identical).
fn headers() -> Vec<BlockHeader> {
    vec![
        BlockHeader {
            version: 1,
            prev_block: h("26b59a8f4e836a0a0b3c9e608e79f51605869b5b5c322c456c8ee5b423f0f4ed"),
            merkle_root: h("dc134f1079d32988c8b4bf05c97a60ef108a2ad3ed5d7eb6350b0839bfdfc484"),
            uncles_root: Hash256::ZERO,
            miner: h("755385b113fae07aff65a95fab9279cbb38516299790c5b07ee68951972fe7b3"),
            time: 1_791_228_496, // 2026-10-05 19:28:16 UTC
            bits: 0x1d12_4c0d,
            height: 1_000,
            nonce: 1_897_142,
        },
        BlockHeader {
            version: 1,
            prev_block: h("1307ca1e7a794f09787b1e678f7aac8221326edd5d378c374cc2d65b31301c69"),
            merkle_root: h("d459ef735fadd663016e02e4abe10d187b0b0dabdf99a7a8905926aa1549e7c4"),
            uncles_root: Hash256::ZERO,
            miner: h("8369f12e8e3ad396d51f8569167641aaf2d5685e740b0cb1f1861e9015682cd1"),
            time: 1_791_719_172, // 2026-10-11 11:46:12 UTC
            bits: 0x1d13_9afe,
            height: 2_000,
            nonce: 467_870,
        },
        BlockHeader {
            version: 1,
            prev_block: h("c725221f816b4c19f9bde1788f3ffe6484d790a03cf62a9861bfa5890f628502"),
            merkle_root: h("f714e0df9386da615ad4f338964bb9a644e6a218921e96f40550c8aec5d9edf5"),
            uncles_root: Hash256::ZERO,
            miner: h("e01885d8fcf5fe5e22d7a061472edd06290430fc77e2a83eafc1bd946665e7e6"),
            time: 1_792_338_314, // 2026-10-18 15:45:14 UTC
            bits: 0x1d18_8173,
            height: 2_500,
            nonce: 283_787,
        },
        BlockHeader {
            version: 1,
            prev_block: h("e853144af421c641bfa77c1e5489200b82c60ca20ed01f2407ae6a3835ba46c4"),
            merkle_root: h("634428b676585ea5c0053d4b9b03d4b55066d0e84c1b067b57d0578851c4a08f"),
            uncles_root: Hash256::ZERO,
            miner: h("caab36fe9818f7c9e57fb78cbe3cba1092bad6f329763c22f751e50584bc2016"),
            time: 1_792_401_400, // 2026-10-19 09:16:40 UTC
            bits: 0x1d17_59e4,
            height: 3_000,
            nonce: 731_226,
        },
        BlockHeader {
            version: 1,
            prev_block: h("5b8c420db08c82c01ab84ea60dc4f62f28e18c26c1f441b541685ebfcec31622"),
            merkle_root: h("b673e5b530385e3c3365722e7b15ee7decca46f007eac2bfa7f35f845a2c7edd"),
            uncles_root: Hash256::ZERO,
            miner: h("8a4f8d19fb8ea973838069b496da548ccce84b0bce99e600a15ec92877f13ddd"),
            time: 1_792_881_577, // 2026-10-24 22:39:37 UTC
            bits: 0x1d13_96df,
            height: 4_000,
            nonce: 709_665,
        },
        BlockHeader {
            version: 1,
            prev_block: h("ca826a840dd302f99490d3d3bbe9881e555779c6c665a8bb63dac819c43813f1"),
            merkle_root: h("271bbb93036d2b58988ced0b5ea6746cf41d74609c8208b99472778e3ce479f9"),
            uncles_root: Hash256::ZERO,
            miner: h("5aa605450a63198468d68765c56eccbd3931c1e8939ac173368a175494ed2133"),
            time: 1_793_112_150, // 2026-10-27 14:42:30 UTC
            bits: 0x1d14_dcdb,
            height: 5_000,
            nonce: 380_850,
        },
        BlockHeader {
            version: 1,
            prev_block: h("ed7a341a0d99ac2b3cdc92e19c9ce49b1d50d5b4ae335381b9ce3d8ac12cdb5f"),
            merkle_root: h("56a6ecba59d3518ce884553fbe9a57f7cc257e0561388072871c6d94dde142b9"),
            uncles_root: Hash256::ZERO,
            miner: h("9f4b390e41b2fd7bf113650dca9b11a4273418b9d3e83e5978e06e194801a404"),
            time: 1_793_565_038, // 2026-11-01 20:30:38 UTC
            bits: 0x1d21_f704,
            height: 6_000,
            nonce: 320_895,
        },
        BlockHeader {
            version: 1,
            prev_block: h("0b7734d50a4bf39135311a868c3ea8ec1adb275fb5fccbe3c7324dfdfb7daded"),
            merkle_root: h("22e20891a5c643e6af4af0475c790e9c49b6dcf18e7d6a8438d93650d904e35d"),
            uncles_root: Hash256::ZERO,
            miner: h("77ffe333d08072e8ea09798a233de4b4c08570e1d6c1346bcdc28765ff3a8c2a"),
            time: 1_794_170_025, // 2026-11-08 20:33:45 UTC
            bits: 0x1d19_5dbe,
            height: 7_000,
            nonce: 506_453,
        },
        BlockHeader {
            version: 1,
            prev_block: h("c9fcc43efadb7b5e2696c8cba8e3003b498ffac2284200064e86433575277dc3"),
            merkle_root: h("65d2ff0ec41638098a60c5ab3e7fd6ea51a04cfba38fa427de620e11d636b177"),
            uncles_root: Hash256::ZERO,
            miner: h("26431a1a428a837e552a64769fd1798b1a2aa07630e90ff518609ee65cacfa9d"),
            time: 1_794_649_290, // 2026-11-14 09:41:30 UTC
            bits: 0x1d27_0239,
            height: 8_000,
            nonce: 339_490,
        },
        BlockHeader {
            version: 1,
            prev_block: h("d47ffaf6786d871cac734c2909be0baecdd898c7b282e92ab906d8183adb8915"),
            merkle_root: h("bfe9cde56c09145c6c63fad7517575576fa58af212d768847aa631db29ac7427"),
            uncles_root: Hash256::ZERO,
            miner: h("2a667f397069e725108e3265c7f5e1356e19401045126d52d0e8f049935ed80e"),
            time: 1_795_184_520, // 2026-11-20 14:22:00 UTC
            bits: 0x1e00_be03,
            height: 9_000,
            nonce: 183_202,
        },
        BlockHeader {
            version: 1,
            prev_block: h("3f1b4325890ebbb0e94b945617e1a7e0ee2f6804b1510a69c9277deae471ab48"),
            merkle_root: h("0298265b9cafc78795294be7a2f260bf2cbf8564d72013b0ceca36fbe292ab3c"),
            uncles_root: Hash256::ZERO,
            miner: h("a9c6059f8e320c7292c16bb51a6b0deb6ac3ee718556b64fbd871076968aaddb"),
            time: 1_797_728_099, // 2026-12-20 00:54:59 UTC
            bits: 0x1d1a_e5f5,
            height: 10_000,
            nonce: 731_985,
        },
        BlockHeader {
            version: 1,
            prev_block: h("aa48a572e861af1b6ef8badc8b23262206190a29bbd790abb8779c8a81732afe"),
            merkle_root: h("2d7d94824a8b6c9ccf5754313e70f14ae5e57e4b52888c129d8d9e9359d61fbe"),
            uncles_root: Hash256::ZERO,
            miner: h("6d01c7eac98854194206018cc48d790b809206c1ef65dd442f9824468fea3519"),
            time: 1_798_056_934, // 2026-12-23 20:15:34 UTC
            bits: 0x1d24_61e4,
            height: 11_000,
            nonce: 625_218,
        },
        BlockHeader {
            version: 1,
            prev_block: h("54b939d45a00044a6a3a14f79ccb03e77b6d44fca43926ba88ab425e69ae4240"),
            merkle_root: h("31fe7788852b18ef8a8d0cde2917c0c8aac6d702e3a01d1c1d6f4ff1152768f4"),
            uncles_root: Hash256::ZERO,
            miner: h("c5a90f966495376a06d28b28f2daad4b958c2ded4882674b9dbb71ba1c58da08"),
            time: 1_798_219_418, // 2026-12-25 17:23:38 UTC
            bits: 0x1d12_17b4,
            height: 12_000,
            nonce: 1_587_094,
        },
        BlockHeader {
            version: 1,
            prev_block: h("6b1f3012dee42b6c8470ea3fdc868e47ecee2eaf3f8ece21aa1d749bf2a5d920"),
            merkle_root: h("7b2fd19da0698ae86d8b64c4c1f8ca56e25975e224bf389317d579caeb9d4fa2"),
            uncles_root: Hash256::ZERO,
            miner: h("d5f0680b67e06886ac5ee9c82e941b206b9765cdf7a7eb3e6675c27998968d62"),
            time: 1_798_389_366, // 2026-12-27 16:36:06 UTC
            bits: 0x1d1a_9e7b,
            height: 13_000,
            nonce: 408_325,
        },
        BlockHeader {
            version: 1,
            prev_block: h("32e7aefa8640d189485dbf217fe0cdcc938c02072d9acd0c0abc6d3e9ed4d7b9"),
            merkle_root: h("34d13f3efb2f6d9acae0d35657b3947473ede30f5737b2234a07613d574c69b3"),
            uncles_root: Hash256::ZERO,
            miner: h("8a11f183e442af48da2241ced54379149a91f57770ecf0cdfbd1f0365e21b22c"),
            time: 1_798_585_725, // 2026-12-29 23:08:45 UTC
            bits: 0x1d1b_46b8,
            height: 14_000,
            nonce: 72_632,
        },
    ]
}

#[test]
fn each_testnet_anchor_is_a_mined_testnet_block() {
    let anchors = validate::anchors(Network::Testnet);
    let headers = headers();
    assert_eq!(anchors.len(), headers.len());
    let pow = Q21Pow::new(Network::Testnet);
    for ((height, id), header) in anchors.iter().zip(&headers) {
        assert_eq!(*height, header.height);
        assert_eq!(
            header.block_id(),
            *id,
            "anchor {height}: the id is its header's"
        );
        assert!(
            pow.check(header).is_ok(),
            "anchor {height}: the work is there"
        );
    }
}

/// The anchors of a release cover the network's past up to the last days.
/// Fails until they are brought forward with `RELEASE_HEIGHT_TESTNET`.
#[test]
fn the_last_anchor_is_not_left_behind() {
    let last = validate::last_anchor_height(Network::Testnet);
    let tip = validate::RELEASE_HEIGHT_TESTNET;
    assert!(
        last + validate::MAX_ANCHOR_AGE >= tip,
        "the last anchor is block {last}, {} blocks below the network ({tip})",
        tip.saturating_sub(last)
    );
    // Nor too young: a block that could still be undone is no anchor.
    assert!(last + q21_core::consensus::BODY_WINDOW as u64 <= tip);
}
