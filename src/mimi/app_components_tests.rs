//! A room founded here and the leaves made for it, read as a strict reader of mls-extensions §5 reads them: the
//! GroupContext's `app_components` names every component it holds, and every leaf lists every component it names.

#[cfg(not(feature = "virtual-clients"))]
use openmls::prelude::LeafNodeParameters;
use openmls::prelude::{AppDataDictionary, Extensions, GroupContext, MlsGroup};

use super::*;
use crate::mimi::app_data::{
    mimi_commit_app_data_pending, mimi_create_group_app_data, mimi_generate_identity_app_data,
    Change,
};
use crate::mimi::{complete_welcome, prepare_welcome_retirement};
use crate::mls::pending::open_group;

const LIST: u16 = 0x0022;
const OPERATIONAL: u16 = 0x0024;
const ROLES: u16 = 0x0025;
const BASE_POLICY: u16 = 0x0027;

/// What a strict reader refuses in a room whose GroupContext holds `context` and whose leaves hold `leaves`, or `None`
/// when it takes the room: a component held but not named in `app_components` (the GroupContext is invalid), or a leaf
/// that does not list a component the room names in its `app_components` or its `safe_aad` (it cannot be in the room).
/// GREASE is ignored, and so is `safe_aad` as an entry of an `app_components` list.
fn refusal(
    context: Option<&AppDataDictionary>,
    leaves: &[Option<&AppDataDictionary>],
) -> Option<String> {
    let Some(context) = context else {
        return None;
    };
    let required = match context.get(&APP_COMPONENTS) {
        Some(value) => component_ids(value)?,
        None => Vec::new(),
    };
    let required_safe_aad = match context.get(&SAFE_AAD) {
        Some(value) => component_ids(value)?,
        None => Vec::new(),
    };
    for (index, leaf) in leaves.iter().enumerate() {
        let listed = leaf
            .and_then(|leaf| leaf.get(&SAFE_AAD))
            .and_then(component_ids)
            .unwrap_or_default();
        if let Some(missing) = required_safe_aad.iter().find(|id| !listed.contains(id)) {
            return Some(format!(
                "leaf {index} does not list {missing:#06x} in its safe_aad"
            ));
        }
    }
    for entry in context.entries() {
        let id = entry.id();
        if id != APP_COMPONENTS && id != SAFE_AAD && !required.contains(&id) {
            return Some(format!("the room holds {id:#06x} and does not name it"));
        }
    }
    for (index, leaf) in leaves.iter().enumerate() {
        let listed = leaf
            .and_then(|leaf| leaf.get(&APP_COMPONENTS))
            .and_then(component_ids)
            .unwrap_or_default();
        if let Some(missing) = required
            .iter()
            .find(|id| **id != SAFE_AAD && !listed.contains(id))
        {
            return Some(format!("leaf {index} does not list {missing:#06x}"));
        }
    }
    None
}

fn group_refusal(group: &MlsGroup) -> Option<String> {
    let context: &Extensions<GroupContext> = group.extensions();
    let public = group.public_group();
    let leaves: Vec<_> = public
        .members()
        .map(|member| {
            public
                .leaf(member.index)
                .unwrap()
                .extensions()
                .app_data_dictionary()
                .map(|dictionary| dictionary.dictionary())
        })
        .collect();
    refusal(
        context
            .app_data_dictionary()
            .map(|dictionary| dictionary.dictionary()),
        &leaves,
    )
}

fn dictionary(entries: &[(u16, Vec<u8>)]) -> AppDataDictionary {
    let mut dictionary = AppDataDictionary::new();
    for (id, value) in entries {
        dictionary.insert(*id, value.clone());
    }
    dictionary
}

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// A room's hub answer: its `app_components` list and the state it founds the room with, without the participant
/// list, which the creator adds.
fn hub_answer() -> Vec<(u16, Vec<u8>)> {
    vec![
        (
            APP_COMPONENTS,
            encode_component_ids(&[OPERATIONAL, ROLES, BASE_POLICY]).unwrap(),
        ),
        (OPERATIONAL, b"operational".to_vec()),
        (ROLES, b"roles".to_vec()),
        (BASE_POLICY, b"policy".to_vec()),
    ]
}

/// The checker itself, both ways: a GroupContext holding a component it does not name is refused, and so is a leaf
/// that lists nothing (as a leaf made before leaves listed their components does), or does not list one the room
/// names; a room naming all it holds, with leaves listing them, is taken. `safe_aad` and GREASE are ignored.
#[test]
fn a_strict_reader_refuses_an_unnamed_component_or_an_unlisted_leaf() {
    let named = |ids: &[u16]| encode_component_ids(ids).unwrap();
    let room = dictionary(&[
        (APP_COMPONENTS, named(&[LIST, ROLES])),
        (LIST, b"l".to_vec()),
        (ROLES, b"r".to_vec()),
        (SAFE_AAD, named(&[])),
    ]);
    let full = dictionary(&[(
        APP_COMPONENTS,
        named(&[APP_COMPONENTS, LIST, ROLES, 0x0A0A]),
    )]);
    let short = dictionary(&[(APP_COMPONENTS, named(&[APP_COMPONENTS, LIST]))]);
    let silent = dictionary(&[]);
    assert_eq!(refusal(Some(&room), &[Some(&full), Some(&full)]), None);
    assert!(refusal(Some(&room), &[Some(&full), Some(&short)])
        .unwrap()
        .contains("leaf 1"));
    assert!(refusal(Some(&room), &[Some(&silent)]).is_some());
    assert!(refusal(Some(&room), &[None]).is_some());
    let unnamed = dictionary(&[
        (APP_COMPONENTS, named(&[LIST])),
        (LIST, b"l".to_vec()),
        (ROLES, b"r".to_vec()),
    ]);
    assert!(refusal(Some(&unnamed), &[Some(&full)])
        .unwrap()
        .contains("0x0025"));
    let no_list = dictionary(&[(LIST, b"l".to_vec())]);
    assert!(refusal(Some(&no_list), &[Some(&full)]).is_some());
}

/// A room's `app_components` names every component it is founded with and every one a given list names, and a given
/// list that does not decode is refused. Revert check: name only the given list, and the creator's participant list is
/// held unnamed.
#[test]
fn a_founded_room_names_what_it_holds_and_what_it_was_given() {
    let mut given = hub_answer();
    given[0].1 = encode_component_ids(&[OPERATIONAL, ROLES, BASE_POLICY, 0x0030]).unwrap();
    given.push((LIST, b"alice".to_vec()));
    given.push((SAFE_AAD, encode_component_ids(&[]).unwrap()));
    assert_eq!(
        component_ids(&room_components(&given).unwrap()),
        Some(vec![LIST, OPERATIONAL, ROLES, BASE_POLICY, 0x0030]),
        "PLANT-UNION-DROPPED: the room does not name a component it holds"
    );
    assert_eq!(
        component_ids(&room_components(&[(LIST, b"alice".to_vec())]).unwrap()),
        Some(vec![LIST]),
        "with no list given, the room names what it holds"
    );
    assert!(room_components(&[(APP_COMPONENTS, vec![3, 0, 1, 2])]).is_err());
}

/// A Basic leaf made for an app data room lists the MIMI room components, `app_components` among them, the franking
/// components and one GREASE value; whatever the application names beside them, each once.
#[test]
fn a_leaf_lists_the_mimi_room_components_and_one_grease_value() {
    let listed = leaf_components([0x0030, LIST]);
    let (grease, named) = listed.split_last().unwrap();
    assert_eq!(
        named,
        [
            APP_COMPONENTS,
            FRANK_AAD,
            FRANKING_AGENT,
            LIST,
            0x0023,
            OPERATIONAL,
            ROLES,
            BASE_POLICY,
            0x0030
        ]
    );
    assert_eq!(grease & 0x0F0F, 0x0A0A, "{grease:#06x} is a GREASE value");
}

/// The GroupContext of a room whose hub franks, as a MIMI hub founds one (draft-ietf-mimi-protocol §5.4.1): it names
/// `frank_aad` and `franking_agent` in its `app_components`, holds the hub's `franking_agent`, and lists `frank_aad` in
/// its `safe_aad`.
fn franked_room() -> AppDataDictionary {
    let named = |ids: &[u16]| encode_component_ids(ids).unwrap();
    dictionary(&[
        (
            APP_COMPONENTS,
            named(&[FRANK_AAD, FRANKING_AGENT, LIST, ROLES, BASE_POLICY]),
        ),
        (SAFE_AAD, named(&[FRANK_AAD])),
        (FRANKING_AGENT, b"hub key and credential".to_vec()),
        (LIST, b"l".to_vec()),
        (ROLES, b"r".to_vec()),
        (BASE_POLICY, b"p".to_vec()),
    ])
}

/// A Basic leaf made here can be in a room whose hub franks: it lists both franking components and lists `frank_aad` in
/// its `safe_aad`. The checker refuses a leaf without either. Revert checks: leave the franking components out of
/// [`leaf_components`], or the `safe_aad` entry out of [`basic_leaf_extensions`], and the leaf is refused.
#[test]
fn a_leaf_made_here_can_be_in_a_room_whose_hub_franks() {
    let room = franked_room();
    let extensions = basic_leaf_extensions().unwrap();
    let leaf = extensions.app_data_dictionary().unwrap().dictionary();
    let refused = refusal(Some(&room), &[Some(leaf)]);
    assert!(
        refused
            .as_deref()
            .is_none_or(|why| !why.contains("safe_aad")),
        "PLANT-LEAF-SAFE-AAD-UNLISTED: {refused:?}"
    );
    assert_eq!(refused, None, "PLANT-LEAF-FRANKING-UNLISTED: {refused:?}");

    let named = |ids: &[u16]| encode_component_ids(ids).unwrap();
    let without_franking = dictionary(&[
        (
            APP_COMPONENTS,
            named(&[APP_COMPONENTS, LIST, ROLES, BASE_POLICY]),
        ),
        (SAFE_AAD, named(&[FRANK_AAD])),
    ]);
    assert!(refusal(Some(&room), &[Some(&without_franking)])
        .unwrap()
        .contains("0x0020"));
    let without_safe_aad = dictionary(&[(
        APP_COMPONENTS,
        named(&[FRANK_AAD, FRANKING_AGENT, LIST, ROLES, BASE_POLICY]),
    )]);
    assert!(refusal(Some(&room), &[Some(&without_safe_aad)])
        .unwrap()
        .contains("safe_aad"));
}

/// A room founded from its hub's answer, the creator adding its participant list, is one a strict reader takes: the
/// creator's group, the group a member joins by Welcome, and the group after that member renews its own leaf. Revert
/// check: build a Basic leaf with no list, and the creator's own leaf is refused.
#[test]
fn a_room_founded_from_its_hubs_answer_is_taken_by_a_strict_reader() {
    let (_, alice_kp, alice) =
        mimi_generate_identity_app_data("mimi://hub.example/u/alice".into(), now()).unwrap();
    let (_, bob_kp, bob) =
        mimi_generate_identity_app_data("mimi://hub.example/u/bob".into(), now()).unwrap();
    let _ = alice_kp;
    let mut components = hub_answer();
    components.push((LIST, b"alice".to_vec()));
    let room = mimi_create_group_app_data("room".into(), alice.clone(), components).unwrap();
    let opened = open_group(room.clone(), alice.clone()).unwrap();
    assert_eq!(
        group_refusal(&opened.group),
        None,
        "PLANT-BASIC-LEAF-UNLISTED: the creator's room is refused"
    );
    drop(opened);

    let keep =
        |_: u16, _: Option<&[u8]>, changes: &[Change<'_>]| -> anyhow::Result<Option<Vec<u8>>> {
            Ok(match changes.last() {
                Some(Change::Update(update)) => Some(update.to_vec()),
                _ => None,
            })
        };
    let pending = mimi_commit_app_data_pending(
        room.clone(),
        alice,
        vec![bob_kp],
        Vec::new(),
        vec![(LIST, b"alice,bob".to_vec())],
        &keep,
        Vec::new(),
    )
    .unwrap();
    let welcome = pending.welcome().unwrap().to_vec();
    let prepared = prepare_welcome_retirement(welcome, bob.clone(), Vec::new(), String::new())
        .unwrap_or_else(|_| panic!("the Welcome opens"));
    let bob_state = complete_welcome(prepared)
        .unwrap_or_else(|_| panic!("Bob joins"))
        .0;
    #[allow(unused_mut)]
    let mut opened = open_group(bob_state, bob).unwrap();
    assert_eq!(
        group_refusal(&opened.group),
        None,
        "the group Bob joins by Welcome is refused"
    );

    // Under virtual clients openmls renews a leaf by the emulators' own commits, tested where they are made.
    #[cfg(not(feature = "virtual-clients"))]
    {
        renew_and_check(&mut opened);
    }
}

#[cfg(not(feature = "virtual-clients"))]
fn renew_and_check(opened: &mut crate::mls::pending::OpenedGroup) {
    let _ = opened
        .group
        .self_update(
            &opened.provider,
            &opened.signer,
            LeafNodeParameters::default(),
        )
        .unwrap();
    opened.group.merge_pending_commit(&opened.provider).unwrap();
    assert_eq!(
        group_refusal(&opened.group),
        None,
        "Bob's renewed leaf no longer lists the room's components"
    );
}
