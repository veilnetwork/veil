use veil_nostr::{event::*, rendezvous::*};
use veil_util::discovery_network::DiscoveryNetworkName;

fn main() {
    let name = DiscoveryNetworkName::TESTNET;
    let d = format!(
        "{}.wss.v1",
        keyed_label(
            name,
            include_str!("fixtures/browser-network-key.txt").trim_end()
        )
    );
    let e = sign(
        &identity_from_seed(&[7; 32], 0),
        1700000000,
        KIND_APP_DATA,
        vec![
            vec!["d".into(), d],
            vec!["expiration".into(), "1700000300".into()],
        ],
        "wss://sample-host.trycloudflare.com/ws",
    );
    println!("{}", serde_json::to_string(&e).unwrap());
}
