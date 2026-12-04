//! Falcon message authentication and the authenticated account registry.
//!
//! V25 is intentionally absent from every activation schedule. Legacy message
//! bytes and historical validation remain unchanged until that boundary.
pub mod envelope;
pub mod registry;

#[cfg(test)]
mod tests;

pub fn is_control(kind: crate::proto::MessageType) -> bool {
    matches!(
        kind,
        crate::proto::MessageType::CustodyMigration | crate::proto::MessageType::CustodyRotation
    )
}

pub fn is_user_scheme(scheme: i32) -> bool {
    matches!(
        crate::proto::SignatureScheme::try_from(scheme),
        Ok(crate::proto::SignatureScheme::Ed25519
            | crate::proto::SignatureScheme::Ed25519Falcon512
            | crate::proto::SignatureScheme::Falcon512)
    )
}

/// Newly understood fields remain unknown when replaying historical blocks.
pub fn normalize_data(data: &mut crate::proto::MessageData, enabled: bool) {
    if !enabled || data.r#type != crate::proto::MessageType::CustodyMigration as i32 {
        data.custody_migration_body = None;
    }
    if !enabled || data.r#type != crate::proto::MessageType::CustodyRotation as i32 {
        data.custody_rotation_body = None;
    }
}

pub fn historical_transactions(
    transactions: &[crate::proto::Transaction],
) -> std::borrow::Cow<'_, [crate::proto::Transaction]> {
    let needs = |m: &crate::proto::Message| {
        m.data.as_ref().is_some_and(|d| {
            d.custody_migration_body.is_some() || d.custody_rotation_body.is_some()
        })
    };
    if !transactions.iter().any(|txn| {
        txn.user_messages.iter().any(needs)
            || txn.system_messages.iter().any(|system| {
                match system
                    .block_event
                    .as_ref()
                    .and_then(|e| e.data.as_ref())
                    .and_then(|d| d.body.as_ref())
                {
                    Some(crate::proto::block_event_data::Body::MergeMessageEventBody(body)) => {
                        body.message.as_ref().is_some_and(needs)
                            || body
                                .native_registration
                                .as_ref()
                                .and_then(|r| r.registration.as_ref())
                                .is_some_and(needs)
                    }
                    _ => false,
                }
            })
    }) {
        return std::borrow::Cow::Borrowed(transactions);
    }
    let mut transactions = transactions.to_vec();
    let normalize = |message: &mut crate::proto::Message| {
        if let Some(data) = &mut message.data {
            normalize_data(data, false);
        }
    };
    for txn in &mut transactions {
        for message in &mut txn.user_messages {
            normalize(message);
        }
        for system in &mut txn.system_messages {
            if let Some(crate::proto::block_event_data::Body::MergeMessageEventBody(body)) = system
                .block_event
                .as_mut()
                .and_then(|e| e.data.as_mut())
                .and_then(|d| d.body.as_mut())
            {
                if let Some(message) = &mut body.message {
                    normalize(message);
                }
                if let Some(message) = body
                    .native_registration
                    .as_mut()
                    .and_then(|r| r.registration.as_mut())
                {
                    normalize(message);
                }
            }
        }
    }
    std::borrow::Cow::Owned(transactions)
}
