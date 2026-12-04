use clap::Parser;
use libp2p::identity::ed25519::SecretKey;

#[derive(Parser)]
struct Args {
    /// Also generate the Falcon consensus/libp2p key and validator-set binding.
    #[arg(long)]
    falcon: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let secret_key = SecretKey::generate();
    let keypair = libp2p::identity::ed25519::Keypair::from(secret_key.clone());
    println!("Private key: {} (DO NOT SHARE)", hex::encode(secret_key));
    println!("Public key : {}", hex::encode(keypair.public().to_bytes()));
    if args.falcon {
        let falcon = hypersnap_falcon::keygen(&mut rand::rngs::OsRng);
        println!(
            "Falcon private key: {} (DO NOT SHARE)",
            hex::encode(falcon.as_bytes())
        );
        println!(
            "Falcon public key: {}",
            hex::encode(falcon.public_key().as_bytes())
        );
        let identity = libp2p::identity::Keypair::falcon_from_bytes(falcon.as_bytes())
            .expect("generated Falcon-512 key");
        println!("Falcon peer ID: {}", identity.public().to_peer_id());
        println!(
            "Validator-set entry: {}:{}",
            hex::encode(keypair.public().to_bytes()),
            hex::encode(falcon.public_key().as_bytes())
        );
    }
}
