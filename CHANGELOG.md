# Changelog

This crate uses 0.x semantic versions: a minor version changes the public API or a wire format, a patch changes
anything else. There is no API-stability guarantee before 1.0 (see the README).

## Unreleased

- A group's state holds the group's own entries and none of the identity's KeyPackages. A join wrote the identity's whole
  storage into the new group's state, where the KeyPackages it did not use stayed with their private keys. Now a join,
  another member's Commit and a confirmed Commit of one's own leave them out, so a state that has them loses them at its
  next epoch. The identity bundle keeps them, and that is where the next Welcome looks. States are smaller; no function
  or format changes, and nothing that reads a state looks for these entries.
- `pgp_derive_deterministic` derives an `ecc` key only and refuses every other algorithm. An RSA key is found by a search
  for primes whose course belongs to the library that runs it, so no version could promise the same key for the same
  seed. `pgp_generate_key` makes RSA keys as before.
- Tests hold `pgp_derive_deterministic` to fixed values: two seeds with the fingerprints of the primary key and the subkey
  they give, computed without an OpenPGP library, and for each a locked secret key, a message and a signature kept from
  an earlier build. A dependency that draws its random bytes in another order would give another key for the same seed,
  and no test showed it. No function or format changes.
- A `did_webvh` credential is read under two credential types: 0x0008, which draft-atwood-mls-didwebvh-credential-00
  suggests, and 0xF013, which its later text has implementations use until IANA assigns one. Every leaf made for a MIMI
  room lists both, a Basic one too, so it can stand beside a client that knows either. `credential::DidWebvhType` names
  them, and whatever builds a member's leaf or names its credential takes the type it carries: `mimi_create_member_group`
  and its two forms, `mimi_member_credential`, `mimi_sign_as_member`, `member_required_capabilities` and the new
  `mimi_add_member_key_packages`. `mimi_add_key_packages`, `mimi_create_group_app_data` and
  `mimi_regenerate_key_package_app_data` are for Basic identities and refuse a bundle that holds a member leaf. A renewed
  leaf keeps its credential's type: no successor rule takes another. A new last-resort KeyPackage replaces the previous
  one of its own credential type only. `configure_did_webvh` is gone, and `mimi::heads_component` always names the
  record's component.
- A MIMI room follows a member that leaves with several devices, and one that renews its own leaf by an Update it sends
  alone. `mimi_process_proposal_app_data` takes a Remove of any leaf of the sender's own user, and an Update whose new
  leaf may replace the old one, beside what it took before; everything else is still refused.
  `credential::is_same_user` says whether two leaves are one user's. A Commit that takes in such an Update raises the
  `did_webvh_heads` record to the log the Update brings, without which the Commit was refused before it was sent.
- `MimiCommitSummary` has a new field, `proposals`: each proposal a Commit applies, with the leaf that proposed it,
  whether the Commit takes it in by reference, and for an AppDataUpdate the component with its update as it was sent, or
  that the component is removed. A caller can judge a change by who asked for it, since the next committer has to include
  what others proposed. A caller that builds a `MimiCommitSummary` itself has to give the field. No wire format changes.
- `external_part` seals and opens one file as MIMI content carries it (draft-ietf-mimi-content §4.5): the whole file under
  AES-128-GCM with a key of its own, and a SHA-256 over the bytes as stored, which is checked before the file is opened.
  A part sealed under another algorithm, or not sealed, is refused by name. The algorithm is chosen in `suite_policy`.
  No existing function or format changes.
- `mimi_process_proposal_app_data_vetting` takes a Remove of another user's leaf where the caller says that the room lets
  its proposer remove it (`canKick`), and never of a leaf where nobody is. `mimi_process_proposal_app_data` refuses every
  such Remove, as before.
- Under `test-helpers`, `mimi::test_proposals` makes a member's proposal: the removal of any leaf, the renewal of its own,
  or an update of a component. A consumer can test what it does with one that no client of its own sends.
- With `did-webvh`, `mimi_commit_renewing_own_leaf` makes a Commit in which a member's device renews its own leaf to the
  member's newer log and removes nothing, with the room's record of heads raised to that log: for a newer log that
  still authorizes every leaf the member holds in the room. After it a leaf whose log branches off an older entry is
  refused. It refuses a credential that carries no newer log than the leaf's own. `mimi_commit_renewing_own_leaf_removing_leaves`
  is unchanged and still refuses a Commit that removes nothing. No existing function or format changes.
- `mls::inspection::commit_made_group_state` says whether a public Commit is the one that made the epoch a group is at,
  from the confirmation tag both carry. A member that is given a Commit again learns from it that it already holds the
  result, which MLS cannot process twice. It reads only. No existing function or format changes.
- A new feature, `test-helpers`, off by default and for tests only, makes a Commit that names an external sender in a
  group (`mimi::test_commits`). MLS takes such a Commit, so a consumer whose rooms take no external sender has to refuse
  it, and needs one to test that with. No existing function or format changes.
- With `did-webvh`, `mimi_commit_renewing_own_leaf_removing_leaves` makes one Commit in which a member's device renews
  its own leaf to the member's newer log and removes the member's leaves that log no longer authorizes, with the room's
  record of heads raised to that log. The three go together because the group rules take none of them alone. After it a
  removed device cannot be put back with the older log. No existing function or format changes.
- `mls::compact_bundle::compact` writes an identity bundle in a small form, and `expand` reads it back. Each `KeyPackage`
  is kept once, as its MLS bytes, and each different credential once, so a bundle of many `KeyPackage`s whose credential
  carries a long log takes a fraction of its JSON. `compact` refuses a bundle its small form would not give back byte for
  byte, and `expand` refuses a small form changed anywhere. The small form holds the bundle's private keys and needs the
  same protection. No existing function or format changes.
- With `did-webvh`, a member leaf signs one more kind of object: `MimiSignLabel::MemberSuccession`, under the label
  `havenmessenger.com/member-succession/v1`, a member's claim that another leaf carries it on, signed by a leaf the
  member's log authorized. The label is named under this project's domain, a name no MIMI or MLS document will take,
  and no MLS structure signs under it.
  `mimi_verify_member_signature` checks a member's signature under a label against an Ed25519 key the verifier already
  holds for the member, strictly: a non-canonical signature or a small-order key is refused.
- With `did-webvh`, a member processes a Commit that removes it from an app data room. The did_webvh rules read the
  tree after a Commit, which the member a Commit removes does not hold, and refused the Commit for that reason, so a
  removed member could never take its own removal. A Commit that removes this member is no longer checked against the
  tree after it; the MLS implementation validates the Commit itself first, and a member the same Commit keeps checks
  the tree after it in full.
- With `did-webvh`, a Commit that adds the first `did_webvh` member to an app data room whose `app_components` does
  not name the `did_webvh_heads` record carries an AppDataUpdate to `app_components`, the room's list with the record
  added, beside the record holding the member's head. A later `did_webvh` add, and a Basic one, leave `app_components`
  as it is. A room holding a leaf that does not list the record cannot name it, and the add is refused before it is
  sent, naming the leaf.
- `app_components` is resolved by the crate in every build, never by the caller's resolver, as a room's hub resolves
  it (mls-extensions-11 §5.1): the last update in a Commit is the complete new list, a remove alone deletes the entry,
  and an update that does not decode as a list of component IDs is refused.

- With `did-webvh`, a Basic leaf made for an app data room (`mimi_generate_identity_app_data`, `mimi_add_key_packages`
  for a Basic bundle) advertises the `did_webvh` credential type beside Basic and lists the `did_webvh_heads`
  component in its `app_components`, so a Basic member can be in a room whose members hold `did_webvh` credentials:
  one such a member founded, which requires the type, or one that names the heads record. Its credential stays Basic.
  A build without `did-webvh` makes the same Basic leaf as before. The tests that held a Basic leaf out of such a room
  (a Basic KeyPackage refused by a member's room, a Basic leaf listing no heads component, a Basic leaf advertising
  the Basic credential type alone) are reversed on purpose, not weakened: a Basic leaf is now meant to join such a
  room, and a test adds one to a room a `did_webvh` member founded and has it read the founder's message.

- `mimi::frank_verify`: message franking, the receiver's half (draft-ietf-mimi-protocol §5.4.1.3).
  `mimi_decrypt_message` decrypts a MIMI room's application message and also returns its `frank_aad` item.
  `check_frank` checks the hub's frank against the content's salt, `senderUri` and `roomUri` and the fan-out's `Frank`
  and acceptance time, in the draft's order: the room's `franking_agent` names the room's hub, the frank's ciphersuite
  is the group's, the hub's signature over `FrankingIntegrityTBS` verifies, the tag is the message's, and the content
  names the member the message is from and the room it came through. It returns the frank to store with the message,
  `Unfranked` for a room whose hub does not frank, or `Unverified` with the reason. A message whose frank fails, or
  that lacks one where the room expects one, is kept and reported unverified; the draft has a receiver discard it. A
  room expects a frank when its GroupContext names a `franking_agent` or its `safe_aad` lists `frank_aad`.

- `mimi::app_data::MimiCommitBundle::group_info` carries no ratchet tree extension. The tree travels beside it in
  `ratchet_tree`, as draft-ietf-mimi-protocol's `HandshakeBundle` sends it, and a hub that takes the pair refuses a
  `GroupInfo` that carries the tree as well. The `GroupInfo` is exported from the group after the commit, as the
  committer's own state exports it once the commit is installed. A Welcome still carries the tree inside its
  `GroupInfo`, and beside it as before.

- `mimi::franking`: message franking, the sender's half (draft-ietf-mimi-protocol §5.4.1.1).
  `mimi_encrypt_message_franked` takes the encoded MIMI content and the salt inside it. In a room whose GroupContext
  names a `franking_agent`, the message carries `HMAC_SHA256(salt, application_data)` as the `frank_aad` Safe AAD
  item; in any other room it is sent as `encrypt_message` sends it. `new_salt` draws a content salt from the operating
  system's generator, and `franking_tag` computes the tag. A plain send in a room that names a `franking_agent` is
  refused, since its receivers discard a message without the tag, and so is a franked send in such a room whose
  `safe_aad` does not list `frank_aad`, which could not carry it.

- `mimi::app_data::mimi_self_update_bundle`: a commit that renews the committer's own leaf in a MIMI room and changes
  nothing else, as a `MimiCommitBundle` with the `GroupInfo` and ratchet tree after it, so a room's hub that takes a
  Commit only as a `HandshakeBundle` (protocol-07 §5.3) takes it and keeps tracking the room's tree. It covers no
  proposal, so it carries the `UpdatePath` that renews the leaf (RFC 9420 §12.4), and no Welcome.
- A room founded by `mimi::app_data::mimi_create_group_app_data` (and its `_with_id` form, and with `did-webvh` the
  member creators) names in its `app_components` every component it holds, other than `app_components` and
  `safe_aad`, together with every one a given `app_components` list names (mls-extensions §5: a GroupContext holding
  state for a component its list does not name is invalid, including the one a new member receives in a Welcome). A
  given list that does not decode is refused. `mimi::didwebvh_rules::founding_components` now returns the
  `did_webvh_heads` record alone, and a member's group takes an `app_components` given beside it, such as the one a
  room's hub hands its creator, where it was refused as a taken id; `COMPONENT_ID_TAKEN` names the heads record and a
  repeated id.
- A Basic leaf made for an app data room (its identity, regenerated and added KeyPackages, and the leaf it founds a
  room with) lists the components it supports in its `app_components`: those of a MIMI room
  (`mimi::app_components::MIMI_ROOM_COMPONENTS`: `app_components`, the participant list, room metadata, operational
  policy, roles list and base room policy) and one GREASE value. A member leaf lists them too, beside what it listed before. A leaf
  made before lists nothing until its owner makes a new KeyPackage.
- `mimi::app_components`, with `mimi-app-data`: the `app_components` codec (`encode_component_ids`,
  `component_ids`), `room_components`, `leaf_components` and `basic_leaf_extensions`.
- A ratchet tree bundled beside a Welcome is joined only as the group's own: the tree the group was joined with must be
  the bundled one, compared as trees (the bundled one's leaves verified, as any received tree is), or the join is
  refused. When the Welcome's GroupInfo carries its own tree, a bundled tree that differs is refused, never set aside.
  A tree ending in blank nodes is malformed (RFC 9420 §12.4.3.3) and refused either way.

- `mimi::app_data::mimi_commit_app_data_bundle_removing_leaves`: `mimi_commit_app_data_bundle`, removing exact leaves,
  each named by its leaf index and the signature key the committer saw there. A member that holds several leaves (one
  per device) has one identity for all of them, so one of its leaves is removed this way. An index that holds no leaf,
  holds another key, is named twice or is the committer's own is refused. With `did-webvh` the `did_webvh_heads`
  record follows the leaves left, as it does for any removal, and the Commit is held to the same rules before it is
  sent.
- With `did-webvh`, a member leaf lists the components it supports in its `app_components` (mls-extensions §5):
  `app_components`, the `did_webvh_heads` record (a client listing the `did_webvh` credential type MUST, per
  draft-atwood-mls-didwebvh-credential), the carrier binding, the application's own components, and one GREASE value.
  A provider holding a request that requires `did_webvh` to the heads record now hands out a member's KeyPackages.
  `mls::member_leaf::set_member_components` and `member_components` name and read the application's components
  (`MemberLeaf::components`, absent from a bundle made before it); `leaf_names_heads` and `key_package_names_heads`
  tell whether a leaf lists the record. `carried_key_package_count` counts only packages that list it: a package made
  before stays held, so a Welcome made from it still joins, but a pool holding it is replaced.
  `mimi::app_components::encode_component_ids` encodes an `app_components` value.
- `mimi::heads_update_versions`, with `did-webvh`: the entries of a `did_webvh_heads` update, each as its SCID and its
  head's version number, refused when the update does not decode or is not sorted, as `resolve_heads` refuses it. A
  reader that keeps no group state, such as a hub judging a Commit, can compare a Commit's record update with the newest
  head it knows for each SCID.
- `mimi::complete_welcome_with_sender`: `complete_welcome_with`, also returning the Welcome's sender (the member whose
  leaf signed the GroupInfo, which committed the Add) as an `mls::groups::IndexedMlsMember`, the shape
  `list_members_with_indices` gives each member. A caller can check who added it before it keeps the room.
  `complete_welcome` and `complete_welcome_with` are unchanged.
- `mimi::app_data::mimi_create_group_app_data_with_id` and, with `did-webvh`,
  `mls::member_leaf::mimi_create_member_group_with_id`: the existing creators with the group id given as bytes, so a
  group can be created under an id that is not UTF-8 (an MLS group id is opaque), as another provider may choose one.
  The `String` forms are unchanged and call these.
- `mls::AuthenticatedSender` carries the sender leaf's credential, `credential_type` and `credential` (its RFC 9420 type
  code and content), read from the same leaf whose key openmls verified, so a caller can resolve who the sender is
  (`credential::read_parts`) rather than only which key signed. A struct literal of it now names the two fields.
- `credential::is_valid_successor_under_parts`: `is_valid_successor_under` for credentials given as their type codes
  and contents, as `read_parts` takes one. The did_webvh successor table checks it gives the same answer under every
  rule.
- `credential::read_parts`: `credential::read` for a credential given as its RFC 9420 type code and content, for a
  caller that keeps credentials as bytes. It reads every credential exactly as `read` does, which the tests check over
  every did_webvh vector.
- `holder_seal`: a small secret sealed to several holders' reader keys (RFC 9180 Base mode, through `reader_seal`),
  each able to open it alone. Every copy is bound to the caller's context and to its holder's key. A list that is empty,
  names a holder twice, or names a key the caller excluded is refused before anything is sealed. A versioned encoding
  is included.
- With `did-webvh`, `credential::didwebvh_controller`: the `mls-didwebvh` controller's API (`UpdateKey`,
  `Parameters`, `DidLog`), writing the same entries byte for byte wherever that controller can. It adds
  `Parameters::portable` for a first entry, and `DidLog::append_with`, which moves a portable DID to another host (its
  document then lists the DID it moved from in `alsoKnownAs`) or changes `alsoKnownAs`. It uses only that crate's public
  items. Every log it holds passes `mls_didwebvh::verify_credential`.
- With `did-webvh`, `credential::did_webvh_log`, a member identity's log on top of it:
  - `create_member_log` writes a portable first entry, with the member's one `mimi:` URI in `alsoKnownAs` and
    pre-rotation from the start. The signing update key is not kept; the next one is returned only sealed to its
    holders, bound to the SCID and the entry that commits to it.
  - `append_member_entry` has a holder open that key, sign the next entry with it, and seal a fresh one.
- CI runs the did_webvh shared-answers check against the interop repository's main branch on the schedule and on
  request (`shared-answers-main`). The per-change check stays on the pinned revision.
- Tests only: `tests/vectors/didwebvh/answers.txt` records this crate's answer to every `did_webvh` vector, one line
  per case, and `uri_successors.json` adds four renewals whose logs name a `mimi:` URI. The tests hold the reader and
  the group rules to the file. The same file, byte for byte, holds the interop repository's hub reader to the same
  answers, and CI checks the two copies against each other (`scripts/check_didwebvh_shared_answers.sh`).
- With `did-webvh`, the `did_webvh` credential's group rules (draft-atwood-mls-didwebvh-credential §The Heads Component,
  §Group Consistency Rules) hold in MIMI rooms whose state lives in the app data dictionary:
  - **The record:** the `did_webvh_heads` component (the `mls-didwebvh` code points) is resolved by the crate itself,
    never by the caller's `Resolve`. A removal or an unsorted update is refused.
  - **Receiving:** `mimi_process_commit_app_data` refuses, before the merge, a commit that breaks Expected Heads, Record
    matches, Consistency with the reference entry or Authorization, over the tree after it as the MLS implementation
    computes it, each leaf read with its own signature key. It also refuses a group whose `did_webvh` members are not
    named in `app_components`, and a `did_webvh` external sender. Refusals are a `CommitRefusal` with reason
    `Credential`.
  - **Sending:** `mimi_commit_app_data_bundle` adds the record's update itself when the tree after the commit calls for
    one. It refuses a caller's own update to the record, and checks its own staged commit against the same rules
    before returning it.
  - **Joining:** `complete_welcome` refuses a joined app data room whose tree and record break the rules a joiner
    checks.
  - **KeyPackages:** a `did_webvh` KeyPackage is added only when its log verifies and authorizes its leaf key.
  - **Member listings:** `list_members_with_indices` and a pending commit's summary name a `did_webvh` member by its
    SCID (`credential::identity_bytes`). Other credentials are unchanged.
  - **Groups without an app data dictionary** (the native lane's, and the MIMI lane's AppSync rooms) can't name the
    record, so they take no `did_webvh` leaf. Their receive paths (`mls_process_commit`, `mls_process_commit_appsync`
    and its variants) refuse a commit that brings one in, by an Add, an Update or the committer's path. Their joins
    (`process_welcome`, `complete_welcome`) refuse a tree that holds one, and their add functions refuse a `did_webvh`
    KeyPackage. Only the leaves a commit brings are read, so these rooms do no extra work.
  - **API addition:** `mimi_process_commit_app_data_with` takes a `SuccessorRule` from the caller (`Fleet` for a room its
    members order). `mimi_process_commit_app_data` keeps `Mimi`. **API change:** `mimi_process_commit_app_data_summarized`
    takes the rule after `resolve`.

  The tests run the reference implementation's commit and join vectors through the rules, and drive app data rooms of
  `did_webvh` members through each path: a missing record update, a device its SCID's recorded head no longer
  authorizes, a fork of a recorded log, and a room whose record lacks a member.

- `credential`: the one place the crate reads what an MLS credential says about its member, and decides when one
  credential may replace another in a member's leaf (RFC 9420 §5.3, §5.3.1). `credential::read` takes a credential with
  its leaf's signature key: a Basic credential names its identity bytes; with `did-webvh`, a `did_webvh` credential
  names its SCID and its one `mimi:` `alsoKnownAs` URI, only when its log verifies and authorizes that key; any other
  type names nothing. Three successor rules, which agree on Basic credentials (the same identity bytes):
  - `is_valid_successor`, the credential's own rule: for `did_webvh`, the draft's (the same SCID, the old log a prefix
    of the new), each log authorizing its own leaf's key;
  - `is_valid_fleet_successor`: that, and the `mimi:` URI named for the first time or kept;
  - `is_valid_mimi_successor`: that, and a `mimi:` URI the old credential names and the new one keeps, the rule a MIMI
    hub reading the same credential applies.

  `credential::SuccessorRule` names them. The leaf-identity check on the commit receive paths reads each leaf with its
  own signature key and holds it to the rule of whoever orders the group's commits: the native lane's
  `mls_process_commit` takes `Fleet`; the MIMI lane's `mls_process_commit_appsync` and `mimi_process_commit_app_data`
  take `Mimi`, a hub-ordered room's rule. For Basic credentials every answer is unchanged. **API change:**
  `mls_process_commit_appsync_with` and `mimi_process_commit_summarized` take a `SuccessorRule` after `lifetimes`, so
  a caller whose rooms its own members order passes `Fleet` and a hub-ordered caller passes `Mimi`. With `did-webvh`,
  `credential::configure_did_webvh` sets the code points once (the `mls-didwebvh` defaults otherwise). The tests read
  the reference implementation's vectors and a DIF did:webvh subset (`tests/vectors/didwebvh/`), the same files a MIMI
  hub's tests read.
- A `virtual-clients` feature, off by default, turning on openmls's virtual-clients draft (and `mimi-app-data`, since
  the draft needs openmls's extensions draft). Under the draft openmls creates every message and commit unconfirmed
  and offers no call that sends without that step, so with the feature each of this crate's sends and commits is
  confirmed as it is created (`mls::single_sender`), keeping no secret beyond the call. That is what a build without
  the feature does, and it is correct while exactly one emulator sends for each virtual-client leaf; an application
  with several sending emulators per leaf must confirm only after the delivery service accepts. A build without the
  feature is unchanged: its sends are openmls's own methods, and CI checks that it turns on none of the draft, and
  that no library build turns on openmls's `test-utils`, which the crate's tests use. Commit refusals caused by the
  draft (`VirtualClientsError`, `MalformedVcCommitData`, a derivation epoch that does not register) map to `Other`.
- For a consumer that turns on `did-webvh`: the `[patch]` that takes `jmap-did-types` from crates.io applies only
  where this crate is the workspace root. A workspace that depends on this crate and turns the feature on needs the
  same `[patch."https://github.com/MarkAtwood/crate-jmap"]` entry in its own root manifest, or that crate comes from
  its git repository.

- A `did-webvh` feature, off by default: it brings in `mls-didwebvh`, the reference crate of the did_webvh MLS
  credential (draft-atwood-mls-didwebvh-credential), for its log verification and group rules, and turns on
  `mimi-app-data`, where those rules keep their record. Nothing uses it yet. The crate is taken from its repository at
  one exact revision, the revision the interop hub uses, so a client and a hub validate a credential the same way; its
  did:webvh verifier comes from its crates.io release. A build without the feature carries none of it, which CI checks.
  The manifest-purity guard allows that one crate from that repository, and now also refuses a second revision of
  OpenMLS or of `mls-didwebvh`. `serde`, `serde_json` and `thiserror` move to the patch releases the crate requires.

- A member's renewed leaf keeps its credential identity (RFC 9420 §5.3.1, a valid successor). The commit receive paths
  (`mls::groups::mls_process_commit`, `mimi::mls_process_commit_appsync` and its variants, and
  `mimi::app_data::mimi_process_commit_app_data`) refuse a commit, before it is merged, whose UpdatePath leaf, or an
  Update proposal's leaf, carries another identity than the leaf it replaces: both must be Basic credentials with the
  same identity bytes. The refusal is a `CommitRefusal` with reason `Credential`, and the caller's state is unchanged. A
  signing-key rotation keeps the identity and is taken as before.
- `mimi::prepare_welcome_pinned` with `ExternalSendersPin`: a Welcome join that states what the joined group's external
  senders must be. With `NoExternalSenders`, a group naming any external sender is refused after the spend
  (`MimiWelcomeError::Spent`), so no party the joiner did not configure gets an external sender's standing; with `Hub`, it
  must name exactly that hub. `prepare_welcome_retirement` is unchanged: an empty hub key leaves them unchecked.
- `mimi::app_data::mimi_commit_app_data_bundle`: a MIMI commit with what the room's hub takes beside it
  (draft-ietf-mimi-protocol §5.3 `HandshakeBundle`): the bare Welcome for added members, the committer-signed
  `GroupInfo` for the epoch after the commit (TLS, no `MLSMessage` wrap), and the ratchet tree after it, from which a hub
  that does not yet track the room's tree starts tracking it. The `GroupInfo` carries the external public key, as
  openmls puts in every `GroupInfo` it exports. `mimi_commit_app_data_pending` is the same commit without them; its
  output is unchanged.
- `hpke-rs` 0.8 (from 0.7), the version openmls builds on, so the crate links one HPKE stack. Targeted messages and
  the reader seal build their HPKE context with `try_new`: if the system's randomness can't be had, the operation is
  refused with its usual error instead of panicking. Their wire output is unchanged; the stored vectors still match
  byte for byte.
- `mls::rotation::rotate_signer_pending`: a member stages one commit that renews its leaf and replaces its signing key
  with a new bundle's key, so that once the group has processed it every member verifies the member's messages under
  the new key and refuses the old one. The commit is signed with the current key (receivers verify a commit against the
  committer's leaf as it stood); the caller opens the group with the new bundle once the commit is accepted. A new
  bundle naming another user, with another signature scheme than the group's, carrying the key the leaf already holds,
  or holding a private key that does not sign for its public key (checked with a probe signature) is refused before
  anything is staged. `leaf_uses_bundle` tells from a group state whether the member's leaf already carries a bundle's
  signing key; the bundle's private key is wiped when it returns.
- Read-only views for the MIMI lane (`mimi::view`): a group as its member's state has it (epoch, suite, own leaf, each
  leaf's identity, credential type and lifetime, GroupContext extensions and app data components), a KeyPackage as
  published (suite, lifetime, extensions, capabilities, last-resort mark; its signature checked, its lifetime shown even
  when it has ended), and a processed Commit
  (`mimi_process_commit_summarized`, and `mimi_process_commit_app_data_summarized` under `mimi-app-data`: the epoch it
  moved to, its committer, its proposals by type and whether it carried a path). No view carries secret material, and reading one changes no state.
- A feature, `mimi-app-data` (off by default), for MIMI rooms whose state lives in the GroupContext's app data dictionary
  and changes by AppDataUpdate proposals (draft-ietf-mls-extensions §4.6-4.7, draft-ietf-mimi-room-policy): identities
  and groups that support it, a staged commit that adds and removes members with AppDataUpdates, processing such a
  commit, and a leave by proposals (a Remove of the leaver's own leaf and its AppDataUpdates) that the next commit
  includes by reference. One commit changes a component at most once. What a component's value means stays the caller's: the committer and every receiver compute it with the same
  function the caller gives. The feature turns on openmls's `extensions-draft`, under which openmls also marks a
  last-resort KeyPackage with an app data dictionary component instead of the `last_resort` extension.
- openmls moves to its main branch as of 2026-11-18, the commit `Cargo.toml` pins. Commits list their Update, Remove and SelfRemove
  proposals in ascending leaf order; the other changes are in features this crate does not enable.

## 0.1.0 - 2026-11-15

First release of the cryptographic core of Haven's client, native and WASM, as in production use today.

- **OpenPGP** (rPGP, RFC 4880): key generation, encryption, decryption and signatures for Haven's email.
- **MLS** (openmls, RFC 9420): identity generation from a seed, groups, and the cross-provider MIMI operations,
  including the participant-list path.
- **Primitives:** PBKDF2, AES-GCM, AES-CTR, HKDF-SHA256, HMAC-SHA256, BIP-39 and secure random bytes, with known-answer
  tests against published vectors.
- **Secret store:** a handle-based custodian for a session's long-lived secret material.
- **Sealing:** a small payload sealed to a reader's X25519 key (RFC 9180, Base mode), and data sealed in parts that
  each open and check on their own.
- **Signatures:** detached Ed25519 signatures over exact document bytes (RFC 8032).
- **PAKE:** transcript-bound SPAKE2 with explicit confirmation of a server identity key.
- **Policy seams:** ciphersuite selection in one place (`suite_policy.rs`, with a post-quantum demonstration), and MLS
  external commits and proposals refused by construction (`profile.rs`).
- **Builds:** the WASM build is reproducible byte for byte (`docs/REPRODUCIBLE_BUILDS.md`); a threat model and an
  architecture guide are in `docs/`.
