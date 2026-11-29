use super::*;
use crate::identity::generate_identity;
use crate::mls::groups::{
    add_member, create_group, decrypt_message, encrypt_message, process_welcome,
};
use crate::mls::inspection::inspect_private_message;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs()
        .try_into()
        .expect("a clock before 2262")
}

/// Alice's group with Bob in it: Alice's state and bundle, Bob's state and bundle.
fn alice_with_bob() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let (_, _, alice) = generate_identity("alice".to_string(), now()).expect("alice");
    let (_, bob_key_package, bob) = generate_identity("bob".to_string(), now()).expect("bob");
    let group =
        create_group("authenticated-data".to_string(), alice.clone()).expect("create_group");
    let (group, welcome, _) = add_member(group, alice.clone(), bob_key_package).expect("add bob");
    let (bob_state, _) = process_welcome(welcome, bob.clone()).expect("bob joins");
    (group, alice, bob_state, bob)
}

fn position(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("the bytes are in the message")
}

/// The data a message is made with is in its clear header, comes back beside the plaintext, and cannot be changed: a
/// flipped byte makes the message fail to decrypt.
#[test]
fn authenticated_data_is_read_in_the_header_returned_on_decrypt_and_bound_into_the_message() {
    let (group, alice, bob_state, bob) = alice_with_bob();
    let data = b"a statement the relay checks".to_vec();
    let (_, ciphertext) =
        encrypt_message_with_authenticated_data(group, alice, b"hello".to_vec(), &data)
            .expect("send");

    let header = inspect_private_message(&ciphertext)
        .expect("framing")
        .expect("a private message");
    assert_eq!(header.authenticated_data, data);

    let (_, plaintext, _, read) =
        decrypt_message_with_authenticated_data(bob_state.clone(), bob.clone(), ciphertext.clone())
            .expect("bob reads it");
    assert_eq!(plaintext, b"hello");
    assert_eq!(read, data);

    let mut altered = ciphertext;
    let at = position(&altered, &data);
    altered[at] ^= 0x01;
    assert_eq!(
        inspect_private_message(&altered)
            .expect("still framing")
            .expect("a private message")
            .authenticated_data[0],
        data[0] ^ 0x01,
        "the header reads what is there"
    );
    assert!(
        decrypt_message_with_authenticated_data(bob_state, bob, altered).is_err(),
        "a changed byte of authenticated data must fail decrypt"
    );
}

/// A message made with no data is framed as one made by `encrypt_message`, whose data stays empty, and a receiver
/// that does not ask for the data still reads a message that carries some.
#[test]
fn a_message_without_authenticated_data_is_framed_as_before_and_old_readers_still_read_one_with_it()
{
    let (group, alice, bob_state, bob) = alice_with_bob();
    let (group, plain) = encrypt_message(group, alice.clone(), b"hello".to_vec()).expect("send");
    let (group, empty) =
        encrypt_message_with_authenticated_data(group, alice.clone(), b"hello".to_vec(), &[])
            .expect("send with none");
    for ciphertext in [&plain, &empty] {
        let header = inspect_private_message(ciphertext).unwrap().unwrap();
        assert!(
            header.authenticated_data.is_empty(),
            "PLANT-AAD-ADDITIVE: an existing sender's messages carry no authenticated data"
        );
    }
    assert_eq!(
        plain.len(),
        empty.len(),
        "PLANT-AAD-ADDITIVE: no data frames the message as before"
    );

    let (_, with_data) =
        encrypt_message_with_authenticated_data(group, alice, b"hello".to_vec(), b"data")
            .expect("send with data");
    let (bob_state, first, _) = decrypt_message(bob_state, bob.clone(), plain).expect("plain");
    let (bob_state, second, _) = decrypt_message(bob_state, bob.clone(), empty).expect("empty");
    let (_, third, _) = decrypt_message(bob_state, bob, with_data).expect("with data");
    assert_eq!(
        [first, second, third],
        [b"hello".to_vec(), b"hello".to_vec(), b"hello".to_vec()]
    );
}

/// The bound holds at create and on read: a message carrying one byte past it is refused by inspection and by
/// decrypt, even though its framing parses.
#[test]
fn authenticated_data_past_the_bound_is_refused_at_create_and_on_read() {
    let (group, alice, bob_state, bob) = alice_with_bob();
    assert!(encrypt_message_with_authenticated_data(
        group.clone(),
        alice.clone(),
        b"hello".to_vec(),
        &vec![0x5a; MAX_APPLICATION_AUTHENTICATED_DATA_BYTES + 1],
    )
    .is_err());

    let data = vec![0x5a; MAX_APPLICATION_AUTHENTICATED_DATA_BYTES];
    let (_, ciphertext) =
        encrypt_message_with_authenticated_data(group, alice, b"hello".to_vec(), &data)
            .expect("the bound itself is allowed");
    assert_eq!(
        inspect_private_message(&ciphertext)
            .unwrap()
            .unwrap()
            .authenticated_data
            .len(),
        MAX_APPLICATION_AUTHENTICATED_DATA_BYTES
    );

    // The data's length is a four-byte QUIC variable-length integer (0b10 prefix): lengthen the field by one byte.
    let length = u32::try_from(MAX_APPLICATION_AUTHENTICATED_DATA_BYTES).unwrap();
    let prefix = (0x8000_0000_u32 | length).to_be_bytes();
    let mut needle = prefix.to_vec();
    needle.extend_from_slice(&data[..8]);
    let at = position(&ciphertext, &needle);
    let mut longer = ciphertext[..at].to_vec();
    longer.extend_from_slice(&(0x8000_0000_u32 | (length + 1)).to_be_bytes());
    longer.push(0x5a);
    longer.extend_from_slice(&ciphertext[at + 4..]);

    let read = inspect_private_message(&longer);
    assert!(
        read.as_ref()
            .is_err_and(|refused| refused.to_string().contains("authenticated data")),
        "PLANT-AAD-READ-BOUND: inspection must refuse data past the bound: {read:?}"
    );
    assert!(decrypt_message_with_authenticated_data(bob_state, bob, longer).is_err());
}
