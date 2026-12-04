use super::*;
use rustls::{ClientConnection, ServerConnection};

fn drive(
    mut client: ClientConnection,
    mut server: ServerConnection,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    for _ in 0..32 {
        let mut flight = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut flight).unwrap();
        }
        for chunk in flight.chunks(137) {
            let mut input = chunk;
            while !input.is_empty() {
                assert_ne!(server.read_tls(&mut input).unwrap(), 0);
                server.process_new_packets()?;
            }
        }
        let mut flight = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut flight).unwrap();
        }
        for chunk in flight.chunks(137) {
            let mut input = chunk;
            while !input.is_empty() {
                assert_ne!(client.read_tls(&mut input).unwrap(), 0);
                client.process_new_packets()?;
            }
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok((client, server));
        }
    }
    panic!("handshake stalled");
}

fn handshake(
    client: &Keypair,
    client_policy: HandshakePolicy,
    server: &Keypair,
    server_policy: HandshakePolicy,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let client_config =
        make_client_config_with_policy(client, Some(server.public().to_peer_id()), client_policy)
            .unwrap();
    let server_config = make_server_config_with_policy(server, server_policy).unwrap();
    drive(
        ClientConnection::new(Arc::new(client_config), "hypersnap".try_into().unwrap()).unwrap(),
        ServerConnection::new(Arc::new(server_config)).unwrap(),
    )
}

#[test]
fn signature_negotiation_preserves_legacy_and_enforces_falcon() {
    use HandshakePolicy::*;
    let client_id = Keypair::generate_falcon();
    let server_id = Keypair::generate_falcon();
    for client_policy in [Legacy, Compatible, Falcon] {
        for server_policy in [Legacy, Compatible, Falcon] {
            let result = handshake(&client_id, client_policy, &server_id, server_policy);
            if matches!(
                (client_policy, server_policy),
                (Legacy, Falcon) | (Falcon, Legacy)
            ) {
                assert!(
                    result.is_err(),
                    "required Falcon cannot downgrade: {client_policy:?} -> {server_policy:?}"
                );
                continue;
            }
            let (client, server) =
                result.unwrap_or_else(|e| panic!("{client_policy:?} -> {server_policy:?}: {e}"));
            let expected_falcon = client_policy != Legacy && server_policy != Legacy;
            for (conn_certs, expected_id) in [
                (
                    client.peer_certificates().unwrap(),
                    server_id.public().to_peer_id(),
                ),
                (
                    server.peer_certificates().unwrap(),
                    client_id.public().to_peer_id(),
                ),
            ] {
                let certificate = certificate::parse(&conn_certs[0]).unwrap();
                assert_eq!(certificate.peer_id(), expected_id);
                assert_eq!(certificate.uses_falcon(), expected_falcon);
            }
            assert_eq!(
                client.negotiated_key_exchange_group().unwrap().name(),
                sntrup761_kx::SNTRUP761.name()
            );
            assert_eq!(
                server.negotiated_key_exchange_group().unwrap().name(),
                sntrup761_kx::SNTRUP761.name()
            );
        }
    }
}

#[test]
fn classical_peer_identity_compatibility_is_preserved() {
    use HandshakePolicy::*;
    let client_id = Keypair::generate_ed25519();
    let server_id = Keypair::generate_ed25519();
    for (client_policy, server_policy) in [
        (Compatible, Legacy),
        (Legacy, Compatible),
        (Compatible, Compatible),
    ] {
        let (client, server) =
            handshake(&client_id, client_policy, &server_id, server_policy).unwrap();
        let expected_falcon = client_policy == Compatible && server_policy == Compatible;
        assert_eq!(
            certificate::parse(&client.peer_certificates().unwrap()[0])
                .unwrap()
                .uses_falcon(),
            expected_falcon
        );
        assert_eq!(
            certificate::parse(&server.peer_certificates().unwrap()[0])
                .unwrap()
                .uses_falcon(),
            expected_falcon
        );
    }
    assert!(make_client_config_with_policy(&client_id, None, Falcon).is_err());
    assert!(make_server_config_with_policy(&server_id, Falcon).is_err());
}

#[test]
fn falcon_handshake_rejects_wrong_expected_peer() {
    let client_id = Keypair::generate_falcon();
    let server_id = Keypair::generate_falcon();
    let wrong_id = Keypair::generate_falcon().public().to_peer_id();
    let client =
        make_client_config_with_policy(&client_id, Some(wrong_id), HandshakePolicy::Falcon)
            .unwrap();
    let server = make_server_config_with_policy(&server_id, HandshakePolicy::Falcon).unwrap();
    assert!(drive(
        ClientConnection::new(Arc::new(client), "hypersnap".try_into().unwrap()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap()
    )
    .is_err());
}
