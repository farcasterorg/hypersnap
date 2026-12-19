use super::{
    fid_key_len, get_from_db_or_txn, get_many_messages, get_message_with_prefix,
    index_read::{get_union_index_page, index_roots},
    make_fid_key, make_message_primary_key, make_ts_hash, make_user_key_with_prefix, read_fid_key,
    read_ts_hash,
    store::{CompactStateDetails, MergeContext, Store, StoreDef},
    MessagesPage, StoreEventHandler, PAGE_SIZE_MAX, TS_HASH_LENGTH,
};
use crate::hyper::StateContext;
use crate::native_registration::full_link_targets;
use crate::version::version::ProtocolFeature;
use crate::{
    core::error::HubError,
    proto::{link_body::Target, SignatureScheme},
    storage::store::account::StoreOptions,
};
use crate::{proto::message_data::Body, storage::db::PageOptions};
use crate::{
    proto::LinkBody,
    storage::util::{increment_vec_u8, vec_to_u8_24},
};
use crate::{
    proto::MessageData,
    storage::constants::{RootPrefix, UserPostfix},
};
use crate::{
    proto::{Message, MessageType},
    storage::db::{RocksDB, RocksDbTransactionBatch},
};
use std::{borrow::Borrow, sync::Arc};

/**
 * LinkStore persists Link Messages in RocksDB using a two-phase CRDT set to guarantee
 * eventual consistency.
 *
 * A Link is created by a user and points at a target (e.g. fid) and has a type (e.g. "follow").
 * Links are added with a LinkAdd and removed with a LinkRemove. Link messages can
 * collide if two messages have the same user fid, target, and type. Collisions are handled with
 * Last-Write-Wins + Remove-Wins rules as follows:
 *
 * 1. Highest timestamp wins
 * 2. Remove wins over Adds
 * 3. Highest lexicographic hash wins
 *
 * LinkMessages are stored ordinally in RocksDB indexed by a unique key `fid:tsHash`,
 * which makes truncating a user's earliest messages easy. Indices are built to look up
 * link adds in the adds set, link removes in the remove set and all links
 * for a given target. The key-value entries created by the Link Store are:
 *
 * 1. fid:tsHash -> link message
 * 2. fid:set:targetCastTsHash:linkType -> fid:tsHash (Set Index)
 * 3. linkTarget:linkType:targetCastTsHash -> fid:tsHash (Target Index)
 *
 * Before `link_target_activation_heights`, the Set Index cut the target to its first four
 * bytes. Those are zero for every native FID, so all native targets of one author and link type
 * shared a slot and replaced each other. Blocks from that height on write the full target. A
 * message still in the shared slot is found there only for its own target, and leaves the slot
 * when it is deleted, so no existing row has to be rewritten.
 */
#[derive(Clone)]
pub struct LinkStore {
    prune_size_limit: u32,
}

impl LinkStore {
    // Even though fid is 64 bits, we're only using 32 bits for now, to save 4 bytes per key.
    // This is fine until 4 billion users, after which we'll need to do a migration of this key in the DB.
    const FID_BYTE_SIZE: usize = 4;
    const LINK_TYPE_BYTE_SIZE: usize = 8;
    const POSTFIX_BYTE_SIZE: usize = 1;
    const ROOT_PREFIX_BYTE_SIZE: usize = 1;
    const ROOT_PREFIXED_FID_BYTE_SIZE: usize = 33;
    const TARGET_ID_BYTE_SIZE: usize = 4;

    /// The target part of a Set Index key, in the format of the height being executed.
    fn target_key(target_fid: u64) -> Vec<u8> {
        let mut key = make_fid_key(target_fid);
        if !full_link_targets() {
            key.truncate(Self::TARGET_ID_BYTE_SIZE);
        }
        key
    }

    fn target_fid(message: &Message) -> Option<u64> {
        match message.data.as_ref()?.body.as_ref()? {
            Body::LinkBody(LinkBody {
                target: Some(Target::TargetFid(fid)),
                ..
            }) => Some(*fid),
            _ => None,
        }
    }

    /// The older shared slot that may hold `message` in place of its full Set Index `key`.
    /// `None` for targets whose key never changed.
    fn shared_slot(key: &[u8], message: &Message) -> Option<Vec<u8>> {
        let cut = fid_key_len(Self::target_fid(message)?) - Self::TARGET_ID_BYTE_SIZE;
        (full_link_targets() && cut > 0).then(|| key[..key.len() - cut].to_vec())
    }

    fn find_in_set(
        &self,
        db: &RocksDB,
        txn: &RocksDbTransactionBatch,
        key: &[u8],
        message: &Message,
        ctx: StateContext,
    ) -> Result<Option<Vec<u8>>, HubError> {
        let ts_hash = get_from_db_or_txn(db, txn, key)?;
        if ts_hash.is_some() {
            return Ok(ts_hash);
        }
        let Some(slot) = Self::shared_slot(key, message) else {
            return Ok(None);
        };
        let ts_hash = get_from_db_or_txn(db, txn, &slot)?;
        if ts_hash.is_none() {
            return Ok(None);
        }
        // The slot says nothing about which native target it holds; only the message does.
        let stored = get_message_with_prefix(
            db,
            txn,
            ctx.root_prefix(RootPrefix::User),
            message.fid(),
            self.postfix(),
            &vec_to_u8_24(&ts_hash)?,
        )?;
        let same_target =
            stored.is_some_and(|stored| Self::target_fid(&stored) == Self::target_fid(message));
        Ok(ts_hash.filter(|_| same_target))
    }

    fn delete_from_set(
        db: &RocksDB,
        txn: &mut RocksDbTransactionBatch,
        key: Vec<u8>,
        message: &Message,
    ) -> Result<(), HubError> {
        if let Some(slot) = Self::shared_slot(&key, message) {
            let data = message
                .data
                .as_ref()
                .ok_or(HubError::invalid_parameter("invalid message data"))?;
            let ts_hash = make_ts_hash(data.timestamp, &message.hash)?;
            // The slot may belong to another native target, whose link must survive.
            if get_from_db_or_txn(db, txn, &slot)?.is_some_and(|held| held == ts_hash) {
                txn.delete(slot);
            }
        }
        txn.delete(key);
        Ok(())
    }

    pub fn new(
        db: Arc<RocksDB>,
        store_event_handler: Arc<StoreEventHandler>,
        prune_size_limit: u32,
    ) -> Store<LinkStore> {
        Store::new_with_store_def(db, store_event_handler, LinkStore { prune_size_limit })
    }

    pub fn new_with_opts(
        db: Arc<RocksDB>,
        store_event_handler: Arc<StoreEventHandler>,
        prune_size_limit: u32,
        store_opts: StoreOptions,
    ) -> Store<LinkStore> {
        Store::new_with_store_def_opts(
            db,
            store_event_handler,
            LinkStore { prune_size_limit },
            store_opts,
        )
    }

    /// Finds a LinkAdd Message by checking the Adds Set index.
    /// Return the LinkAdd Model if it exists, none otherwise
    ///
    /// # Arguments
    /// * `store` - the Rust data store used to query for finding a LinkAdd message
    /// * `fid` - fid of the user who created the link add
    /// * `r#type` - type of link that was added
    /// * `target` - id of the fid being linked to
    pub fn get_link_add(
        store: &Store<LinkStore>,
        fid: u64,
        r#type: String,
        target: Option<Target>,
    ) -> Result<Option<Message>, HubError> {
        let partial_message = Message {
            data: Some(MessageData {
                fid,
                r#type: MessageType::LinkAdd.into(),
                body: Some(Body::LinkBody(LinkBody {
                    r#type,
                    target,
                    ..Default::default()
                })),
                ..Default::default()
            }),
            ..Default::default()
        };

        store.get_add(&partial_message, None)
    }

    pub fn get_link_adds_by_fid(
        store: &Store<LinkStore>,
        fid: u64,
        r#type: String,
        page_options: &PageOptions,
    ) -> Result<MessagesPage, HubError> {
        store.get_adds_by_fid(
            fid,
            page_options,
            Some(|message: &Message| {
                message
                    .data
                    .as_ref()
                    .is_some_and(|data| match data.body.as_ref() {
                        Some(Body::LinkBody(body)) => r#type.is_empty() || body.r#type == r#type,
                        _ => false,
                    })
            }),
        )
    }

    pub fn get_link_compact_state_message_by_fid(
        store: &Store<LinkStore>,
        fid: u64,
        page_options: &PageOptions,
    ) -> Result<MessagesPage, HubError> {
        store.get_compact_state_messages_by_fid(fid, page_options)
    }

    pub fn get_links_by_target(
        store: &Store<LinkStore>,
        target: &Target,
        r#type: String,
        page_options: &PageOptions,
    ) -> Result<MessagesPage, HubError> {
        let start_prefix: Vec<u8> = LinkStore::links_by_target_key(target, 0, None)?;
        let ctx = store.state_context();
        if ctx.is_hyper() {
            return get_union_index_page(
                &store.db(),
                &index_roots(
                    ctx.root_prefix(RootPrefix::LinksByTarget),
                    RootPrefix::LinksByTarget as u8,
                ),
                &index_roots(ctx.root_prefix(RootPrefix::User), RootPrefix::User as u8),
                &start_prefix[1..],
                store.postfix(),
                page_options,
                page_options.page_size.unwrap_or(PAGE_SIZE_MAX),
                |value| r#type.is_empty() || value.eq(r#type.as_bytes()),
            );
        }

        let mut message_keys = vec![];
        let mut last_key = vec![];

        store.db().for_each_iterator_by_prefix(
            Some(start_prefix.to_vec()),
            Some(increment_vec_u8(&start_prefix)),
            page_options,
            |key, value| {
                if r#type.is_empty() || value.eq(r#type.as_bytes()) {
                    let ts_hash_offset = start_prefix.len();
                    let fid_offset: usize = ts_hash_offset + TS_HASH_LENGTH;

                    let fid = read_fid_key(key, fid_offset);
                    let ts_hash = read_ts_hash(key, ts_hash_offset);
                    let message_primary_key =
                        make_message_primary_key(fid, store.postfix(), Some(&ts_hash));

                    message_keys.push(message_primary_key.to_vec());
                    if message_keys.len() >= page_options.page_size.unwrap_or(PAGE_SIZE_MAX) {
                        last_key = key.to_vec();
                        return Ok(true); // Stop iterating
                    }
                }

                Ok(false)
            },
        )?;

        let messages = get_many_messages(store.db().borrow(), message_keys)?;
        let next_page_token = if last_key.len() > 0 {
            Some(last_key.to_vec())
        } else {
            None
        };

        Ok(MessagesPage {
            messages,
            next_page_token,
        })
    }

    /// Finds a LinkRemove Message by checking the Remove Set index.
    /// Return the LinkRemove message if it exists, none otherwise
    ///
    /// # Arguments
    /// * `store` - the Rust data store used to query for finding a LinkAdd message
    /// * `fid` - fid of the user who created the link add
    /// * `r#type` - type of link that was added
    /// * `target` - id of the fid being linked to
    pub fn get_link_remove(
        store: &Store<LinkStore>,
        fid: u64,
        r#type: String,
        target: Option<Target>,
    ) -> Result<Option<Message>, HubError> {
        let partial_message = Message {
            data: Some(MessageData {
                fid,
                r#type: MessageType::LinkRemove.into(),
                body: Some(Body::LinkBody(LinkBody {
                    r#type,
                    target,
                    ..Default::default()
                })),
                ..Default::default()
            }),
            ..Default::default()
        };

        store.get_remove(&partial_message, None)
    }

    // Generates a unique key used to store a LinkCompactState message key in the store

    fn link_compact_state_add_key_with_prefix(
        root_prefix: u8,
        fid: u64,
        link_type: &String,
    ) -> Result<Vec<u8>, HubError> {
        let mut key = Vec::with_capacity(
            Self::ROOT_PREFIXED_FID_BYTE_SIZE + Self::POSTFIX_BYTE_SIZE + Self::LINK_TYPE_BYTE_SIZE,
        );

        key.extend_from_slice(&make_user_key_with_prefix(root_prefix, fid));
        key.push(UserPostfix::LinkCompactStateMessage.as_u8());
        let type_bytes = &mut link_type.as_bytes().to_vec();
        // Pad with zero bytes
        type_bytes.resize(Self::LINK_TYPE_BYTE_SIZE, 0);
        key.extend_from_slice(&type_bytes);

        Ok(key)
    }

    /// Generates a unique key used to store a LinkAdd message key in the LinksAdd Set index.
    /// Returns RocksDB key of the form <RootPrefix>:<fid>:<UserPostfix>:<targetKey?>:<type?>
    ///
    /// # Arguments
    /// * `fid` - farcaster id of the user who created the link
    /// * `link_body` - body of link that contains type of link created and target ID of the object
    ///                 being reacted to
    fn link_add_key(fid: u64, link_body: &LinkBody) -> Result<Vec<u8>, HubError> {
        Self::link_add_key_with_prefix(RootPrefix::User as u8, fid, link_body)
    }

    fn link_add_key_with_prefix(
        root_prefix: u8,
        fid: u64,
        link_body: &LinkBody,
    ) -> Result<Vec<u8>, HubError> {
        if link_body.target.is_some()
            && (link_body.r#type.is_empty() || link_body.r#type.len() == 0)
        {
            return Err(HubError::validation_failure(
                "targetId provided without type",
            ));
        }

        if !link_body.r#type.is_empty()
            && (link_body.r#type.len() > Self::LINK_TYPE_BYTE_SIZE || link_body.r#type.len() == 0)
        {
            return Err(HubError::validation_failure(
                "link type invalid - non-empty link type found with invalid length",
            ));
        }

        let mut key = Vec::with_capacity(
            Self::ROOT_PREFIXED_FID_BYTE_SIZE
                + Self::POSTFIX_BYTE_SIZE
                + Self::LINK_TYPE_BYTE_SIZE
                + Self::TARGET_ID_BYTE_SIZE,
        );

        key.extend_from_slice(&make_user_key_with_prefix(root_prefix, fid));
        key.push(UserPostfix::LinkAdds.as_u8());
        let type_bytes = &mut link_body.r#type.as_bytes().to_vec();
        // Pad with zero bytes
        type_bytes.resize(Self::LINK_TYPE_BYTE_SIZE, 0);
        key.extend_from_slice(&type_bytes);
        match link_body.target {
            None => {}
            Some(Target::TargetFid(fid)) => key.extend_from_slice(&Self::target_key(fid)),
        }

        Ok(key)
    }

    /// Generates a unique key used to store a LinkRemove message key in the LinksRemove Set index.
    /// Returns RocksDB key of the form <RootPrefix>:<fid>:<UserPostfix>:<targetKey?>:<type?>
    ///
    /// # Arguments
    /// * `fid` - farcaster id of the user who created the link
    /// * `link_body` - body of link that contains type of link created and target ID of the object
    ///                 being reacted to
    fn link_remove_key(fid: u64, link_body: &LinkBody) -> Result<Vec<u8>, HubError> {
        Self::link_remove_key_with_prefix(RootPrefix::User as u8, fid, link_body)
    }

    fn link_remove_key_with_prefix(
        root_prefix: u8,
        fid: u64,
        link_body: &LinkBody,
    ) -> Result<Vec<u8>, HubError> {
        if link_body.target.is_some()
            && (link_body.r#type.is_empty() || link_body.r#type.len() == 0)
        {
            return Err(HubError::validation_failure(
                "targetId provided without type",
            ));
        }

        if !link_body.r#type.is_empty()
            && (link_body.r#type.len() > Self::LINK_TYPE_BYTE_SIZE || link_body.r#type.len() == 0)
        {
            return Err(HubError::validation_failure(
                "link type invalid - non-empty link type found with invalid length",
            ));
        }

        let mut key = Vec::with_capacity(
            Self::ROOT_PREFIXED_FID_BYTE_SIZE
                + Self::POSTFIX_BYTE_SIZE
                + Self::LINK_TYPE_BYTE_SIZE
                + Self::TARGET_ID_BYTE_SIZE,
        );

        // TODO: does the fid and rtype need to be padded? Is it okay not the check their lengths?
        key.extend_from_slice(&make_user_key_with_prefix(root_prefix, fid));
        key.push(UserPostfix::LinkRemoves.as_u8());
        let type_bytes = &mut link_body.r#type.as_bytes().to_vec();
        // Pad with zero bytes
        type_bytes.resize(Self::LINK_TYPE_BYTE_SIZE, 0);
        key.extend_from_slice(&type_bytes);
        match link_body.target {
            None => {}
            Some(Target::TargetFid(fid)) => key.extend_from_slice(&Self::target_key(fid)),
        }

        Ok(key)
    }

    pub fn make_add_key(message: &Message) -> Result<Vec<u8>, HubError> {
        message
            .data
            .as_ref()
            .ok_or(HubError::invalid_parameter("invalid message data"))
            .and_then(|data| {
                data.body
                    .as_ref()
                    .ok_or(HubError::invalid_parameter("invalid message data body"))
                    .and_then(|body_option| match body_option {
                        Body::LinkBody(link_body) => Self::link_add_key(data.fid, link_body),
                        _ => Err(HubError::invalid_parameter("link body not specified")),
                    })
            })
    }

    pub fn make_remove_key(message: &Message) -> Result<Vec<u8>, HubError> {
        message
            .data
            .as_ref()
            .ok_or(HubError::invalid_parameter("invalid message data"))
            .and_then(|data| {
                data.body
                    .as_ref()
                    .ok_or(HubError::invalid_parameter("invalid message data body"))
                    .and_then(|body_option| match body_option {
                        Body::LinkBody(link_body) => Self::link_remove_key(data.fid, link_body),
                        _ => Err(HubError::invalid_parameter("link body not specified")),
                    })
            })
    }

    /// Generates a unique key used to store a LinkAdd Message in the LinksByTargetAndType index.
    /// Returns RocksDB index key of the form <RootPrefix>:<target_key>:<fid?>:<tsHash?>
    ///
    /// # Arguments
    /// * `target` - target ID of the object being reacted to (currently just cast id)
    /// * `fid` - the fid of the user who created the link
    /// * `ts_hash` - the timestamp hash of the link message
    fn links_by_target_key(
        target: &Target,
        fid: u64,
        ts_hash: Option<&[u8; TS_HASH_LENGTH]>,
    ) -> Result<Vec<u8>, HubError> {
        Self::links_by_target_key_with_prefix(RootPrefix::LinksByTarget as u8, target, fid, ts_hash)
    }

    fn links_by_target_key_with_prefix(
        root_prefix: u8,
        target: &Target,
        fid: u64,
        ts_hash: Option<&[u8; TS_HASH_LENGTH]>,
    ) -> Result<Vec<u8>, HubError> {
        if fid != 0 && (ts_hash.is_none() || ts_hash.is_some_and(|tsh| tsh.len() == 0)) {
            return Err(HubError::validation_failure(
                "fid provided without timestamp hash",
            ));
        }

        if ts_hash.is_some() && fid == 0 {
            return Err(HubError::validation_failure(
                "timestamp hash provided without fid",
            ));
        }

        let mut key = Vec::with_capacity(
            Self::ROOT_PREFIX_BYTE_SIZE
                + Self::TARGET_ID_BYTE_SIZE
                + TS_HASH_LENGTH
                + Self::FID_BYTE_SIZE,
        );

        key.push(root_prefix);
        let Target::TargetFid(target_fid) = target;
        key.extend(make_fid_key(*target_fid));

        match ts_hash {
            Some(timestamp_hash) => {
                key.extend_from_slice(timestamp_hash);
            }
            _ => {}
        }

        if fid > 0 {
            key.extend(make_fid_key(fid));
        }

        Ok(key)
    }

    fn secondary_index_key(
        &self,
        ts_hash: &[u8; TS_HASH_LENGTH],
        message: &Message,
        ctx: &StateContext,
    ) -> Result<(Vec<u8>, Vec<u8>), HubError> {
        message
            .data
            .as_ref()
            .ok_or(HubError::invalid_parameter("invalid message data"))
            .and_then(|data| {
                data.body
                    .as_ref()
                    .ok_or(HubError::invalid_parameter("invalid message data body"))
                    .and_then(|body| match body {
                        Body::LinkBody(link_body) => {
                            return link_body
                                .target
                                .as_ref()
                                .ok_or(HubError::invalid_parameter("target ID not specified"))
                                .and_then(|target| {
                                    LinkStore::links_by_target_key_with_prefix(
                                        ctx.root_prefix(RootPrefix::LinksByTarget),
                                        target,
                                        data.fid,
                                        Some(ts_hash),
                                    )
                                    .and_then(|target_key| {
                                        Ok((target_key, link_body.r#type.as_bytes().to_vec()))
                                    })
                                });
                        }
                        _ => Err(HubError::invalid_parameter("link body not specified")),
                    })
            })
    }

    pub fn get_link_removes_by_fid(
        store: &Store<LinkStore>,
        fid: u64,
        r#type: String,
        page_options: &PageOptions,
    ) -> Result<MessagesPage, HubError> {
        store.get_removes_by_fid(
            fid,
            page_options,
            Some(|message: &Message| {
                message
                    .data
                    .as_ref()
                    .is_some_and(|data| match data.body.as_ref() {
                        Some(Body::LinkBody(body)) => r#type.is_empty() || body.r#type == r#type,
                        _ => false,
                    })
            }),
        )
    }
}

impl StoreDef for LinkStore {
    #[inline]
    fn postfix(&self) -> u8 {
        UserPostfix::LinkMessage.as_u8()
    }

    #[inline]
    fn add_message_type(&self) -> u8 {
        MessageType::LinkAdd as u8
    }

    #[inline]
    fn remove_message_type(&self) -> u8 {
        MessageType::LinkRemove as u8
    }

    #[inline]
    fn compact_state_message_type(&self) -> u8 {
        MessageType::LinkCompactState as u8
    }

    #[inline]
    fn is_add_type(&self, message: &Message) -> bool {
        if message.data.is_none() {
            return false;
        }
        let data = message.data.as_ref().unwrap();
        message.signature_scheme == SignatureScheme::Ed25519 as i32
            && data.r#type == MessageType::LinkAdd as i32
            && data.body.is_some()
    }

    #[inline]
    fn is_remove_type(&self, message: &Message) -> bool {
        if message.data.is_none() {
            return false;
        }
        let data = message.data.as_ref().unwrap();
        message.signature_scheme == SignatureScheme::Ed25519 as i32
            && data.r#type == MessageType::LinkRemove as i32
            && data.body.is_some()
    }

    #[inline]
    fn is_compact_state_type(&self, message: &Message) -> bool {
        if message.data.is_none() {
            return false;
        }
        let data = message.data.as_ref().unwrap();
        message.signature_scheme == SignatureScheme::Ed25519 as i32
            && message.data.is_some()
            && data.r#type == MessageType::LinkCompactState as i32
            && data.body.is_some()
    }

    #[inline]
    fn build_secondary_indices(
        &self,
        txn: &mut RocksDbTransactionBatch,
        ts_hash: &[u8; TS_HASH_LENGTH],
        message: &Message,
        ctx: StateContext,
    ) -> Result<(), HubError> {
        let (by_target_key, rtype) = self.secondary_index_key(ts_hash, message, &ctx)?;

        txn.put(by_target_key, rtype);

        Ok(())
    }

    #[inline]
    fn delete_secondary_indices(
        &self,
        txn: &mut RocksDbTransactionBatch,
        ts_hash: &[u8; TS_HASH_LENGTH],
        message: &Message,
        ctx: StateContext,
    ) -> Result<(), HubError> {
        let (by_target_key, _) = self.secondary_index_key(ts_hash, message, &ctx)?;

        txn.delete(by_target_key);

        Ok(())
    }

    fn make_compact_state_add_key(
        &self,
        message: &Message,
        ctx: StateContext,
    ) -> Result<Vec<u8>, HubError> {
        let root_prefix = ctx.root_prefix(RootPrefix::User);
        message
            .data
            .as_ref()
            .ok_or(HubError::invalid_parameter("invalid message data"))
            .and_then(|data| {
                data.body
                    .as_ref()
                    .ok_or(HubError::invalid_parameter("invalid message data body"))
                    .and_then(|body_option| match body_option {
                        Body::LinkCompactStateBody(link_compact_body) => {
                            Self::link_compact_state_add_key_with_prefix(
                                root_prefix,
                                data.fid,
                                &link_compact_body.r#type,
                            )
                        }
                        Body::LinkBody(link_body) => Self::link_compact_state_add_key_with_prefix(
                            root_prefix,
                            data.fid,
                            &link_body.r#type,
                        ),
                        _ => Err(HubError::invalid_parameter(
                            "link_compact_body not specified",
                        )),
                    })
            })
    }

    #[inline]
    fn make_compact_state_prefix(&self, fid: u64, ctx: StateContext) -> Result<Vec<u8>, HubError> {
        let mut prefix =
            Vec::with_capacity(Self::ROOT_PREFIXED_FID_BYTE_SIZE + Self::POSTFIX_BYTE_SIZE);

        prefix.extend_from_slice(&make_user_key_with_prefix(
            ctx.root_prefix(RootPrefix::User),
            fid,
        ));
        prefix.push(UserPostfix::LinkCompactStateMessage.as_u8());

        Ok(prefix)
    }

    #[inline]
    fn make_add_key(&self, message: &Message, ctx: StateContext) -> Result<Vec<u8>, HubError> {
        // Type bytes must be padded to 8 bytes, but we had a bug which allowed unpadded types,
        // so this function allows access to both types of keys
        let root_prefix = ctx.root_prefix(RootPrefix::User);
        message
            .data
            .as_ref()
            .ok_or(HubError::invalid_parameter("invalid message data"))
            .and_then(|data| {
                data.body
                    .as_ref()
                    .ok_or(HubError::invalid_parameter("invalid message data body"))
                    .and_then(|body_option| match body_option {
                        Body::LinkBody(link_body) => {
                            Self::link_add_key_with_prefix(root_prefix, data.fid, link_body)
                        }
                        _ => Err(HubError::invalid_parameter("link body not specified")),
                    })
            })
    }

    #[inline]
    fn make_remove_key(&self, message: &Message, ctx: StateContext) -> Result<Vec<u8>, HubError> {
        let root_prefix = ctx.root_prefix(RootPrefix::User);
        message
            .data
            .as_ref()
            .ok_or(HubError::invalid_parameter("invalid message data"))
            .and_then(|data| {
                data.body
                    .as_ref()
                    .ok_or(HubError::invalid_parameter("invalid message data body"))
                    .and_then(|body_option| match body_option {
                        Body::LinkBody(link_body) => {
                            Self::link_remove_key_with_prefix(root_prefix, data.fid, link_body)
                        }
                        _ => Err(HubError::invalid_parameter("link body not specified")),
                    })
            })
    }

    fn find_add(
        &self,
        db: &RocksDB,
        txn: &RocksDbTransactionBatch,
        message: &Message,
        ctx: StateContext,
    ) -> Result<Option<Vec<u8>>, HubError> {
        let key = StoreDef::make_add_key(self, message, ctx)?;
        self.find_in_set(db, txn, &key, message, ctx)
    }

    fn find_remove(
        &self,
        db: &RocksDB,
        txn: &RocksDbTransactionBatch,
        message: &Message,
        ctx: StateContext,
    ) -> Result<Option<Vec<u8>>, HubError> {
        let key = StoreDef::make_remove_key(self, message, ctx)?;
        self.find_in_set(db, txn, &key, message, ctx)
    }

    fn delete_add_key(
        &self,
        db: &RocksDB,
        txn: &mut RocksDbTransactionBatch,
        message: &Message,
        ctx: StateContext,
    ) -> Result<(), HubError> {
        let key = StoreDef::make_add_key(self, message, ctx)?;
        Self::delete_from_set(db, txn, key, message)
    }

    fn delete_remove_key(
        &self,
        db: &RocksDB,
        txn: &mut RocksDbTransactionBatch,
        message: &Message,
        ctx: StateContext,
    ) -> Result<(), HubError> {
        let key = StoreDef::make_remove_key(self, message, ctx)?;
        Self::delete_from_set(db, txn, key, message)
    }

    #[inline]
    fn get_prune_size_limit(&self) -> u32 {
        self.prune_size_limit
    }

    fn read_compact_state_details(
        &self,
        message: &Message,
    ) -> Result<CompactStateDetails, HubError> {
        let Some(data) = &message.data else {
            return Err(HubError {
                code: "bad_request.validation_failure".to_string(),
                message: "Invalid compact state message: no data".to_string(),
            });
        };
        let Some(Body::LinkCompactStateBody(link_compact_body)) = &data.body else {
            return Err(HubError {
                code: "bad_request.validation_failure".to_string(),
                message: "Invalid compact state message: No link compact state body".to_string(),
            });
        };
        Ok(CompactStateDetails {
            fid: data.fid,
            timestamp: data.timestamp,
            target_fids: link_compact_body.target_fids.clone(),
            link_type: link_compact_body.r#type.clone(),
        })
    }

    fn is_compaction_conflict(
        &self,
        candidate: &Message,
        details: &CompactStateDetails,
        ctx: &MergeContext,
    ) -> bool {
        let Some(Body::LinkBody(link_body)) =
            candidate.data.as_ref().and_then(|data| data.body.as_ref())
        else {
            return false;
        };

        // Once ProtocolFeature::BlockLinks is active, a compact state only compacts links of its
        // own type (so a "follow" compaction can't delete "block" links). Before then, compaction
        // is type-blind. The caller derives the gate from the message's EngineVersion.
        if ctx.version.is_enabled(ProtocolFeature::BlockLinks)
            && link_body.r#type != details.link_type
        {
            return false;
        }

        // Reached only for links this compact state is allowed to compact (same type once the
        // type gate above is active; any type before then):
        if self.is_remove_type(candidate) {
            // 1. Delete all remove messages
            true
        } else if self.is_add_type(candidate) {
            // 2. Delete all add messages whose target is not in the target_fids list
            match link_body.target {
                Some(Target::TargetFid(target_fid)) => !details.target_fids.contains(&target_fid),
                _ => false,
            }
        } else {
            false
        }
    }

    fn compact_state_add_conflict(
        &self,
        message: &Message,
        details: &CompactStateDetails,
    ) -> Option<HubError> {
        let data = message.data.as_ref().unwrap();
        if let Some(Body::LinkBody(link_body)) = &data.body {
            if let Some(Target::TargetFid(target_fid)) = link_body.target {
                // If the add is older than the compact state and its target fid is not in the
                // target_fids list, it is superseded by the compact state and can't be merged.
                if data.timestamp < details.timestamp && !details.target_fids.contains(&target_fid)
                {
                    return Some(HubError {
                        code: "bad_request.conflict".to_string(),
                        message: format!(
                            "Target fid {} not in the compact state target fids",
                            target_fid
                        ),
                    });
                }
            }
        }
        None
    }
}
