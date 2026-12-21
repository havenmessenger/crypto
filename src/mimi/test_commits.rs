//! Commits no room of this library makes, for the tests of a consumer that must refuse them.
//!
//! Compiled only for tests and under the `test-helpers` feature, which no shipped build turns on.

use openmls::group::GroupContext;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;

use crate::mls::pending::{open_group, staged};

/// A Commit by the member that holds `bundle_bytes` which names one external sender in the group (RFC 9420 §12.1.8.1) and
/// changes nothing else: its `GroupContextExtensions` proposal carries every other extension of the group as it is.
/// Returns the member's group state after it, and the Commit.
///
/// The external sender may propose changes to the group from then on without being a member. A room that takes none has to
/// refuse this Commit, since MLS itself does not.
///
/// # Errors
/// When the group state or the bundle does not read, or the MLS implementation does not make the Commit.
pub fn commit_naming_an_external_sender(
    group_state_bytes: Vec<u8>,
    bundle_bytes: Vec<u8>,
    signature_key: Vec<u8>,
    credential_identity: String,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let mut opened = open_group(group_state_bytes, bundle_bytes)?;
    let sender = ExternalSender::new(
        signature_key.into(),
        BasicCredential::new(credential_identity.into_bytes()).into(),
    );
    let mut extensions: Extensions<GroupContext> = opened.group.extensions().clone();
    extensions
        .add_or_replace(Extension::ExternalSenders(vec![sender]))
        .map_err(|e| anyhow::anyhow!("Error naming the external sender: {e:?}"))?;
    let bundle = opened
        .group
        .commit_builder()
        .propose_group_context_extensions(extensions)
        .map_err(|e| anyhow::anyhow!("Error proposing the extensions: {e:?}"))?
        .load_psks(opened.provider.storage())
        .map_err(|e| anyhow::anyhow!("Error loading PSKs: {e:?}"))?
        .build(
            opened.provider.rand(),
            opened.provider.crypto(),
            &opened.signer,
            |_| true,
        )
        .map_err(|e| anyhow::anyhow!("Error building the Commit: {e:?}"))?
        .stage_commit(&opened.provider)
        .map_err(|e| anyhow::anyhow!("Error staging the Commit: {e:?}"))?;
    #[cfg(feature = "virtual-clients")]
    crate::mls::single_sender::confirm_commit(&mut opened.group, &opened.provider, &bundle)?;
    let (commit, _welcome, _group_info) = bundle.into_messages();
    let (state, _, commit) = staged(opened, &commit, None, &[])?.into_merged()?;
    Ok((state.to_vec(), commit))
}
