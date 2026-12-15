//! Format-2 chunked load / commit / migrate. Called from [`super::RedbHistoryStore`].

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{ReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata};
use tracing::debug;
use uuid::Uuid;

use super::keys::{chunk_key, chunk_prefix_end, set_chunk_prefix, set_id_key, user_set_key};
use super::shared::{self, Kind, SharedRef};
use super::tables::{
    IMAGE_BLOBS, PAIR_BLOBS, PRESERVED_BLOBS, SETS_BLOB, SETS_HEADER, SETS_MANIFEST, SETS_META,
    SETS_NAME, SETS_POLICY, SetMetaValue, THUMB_BLOBS, USER_SETS,
};
use super::{FORK_RECEIPTS, FORK_RECEIPT_TIMES, RedbHistoryStore, StoreError};
use crate::chat_images::{
    ExtractedImage, defer_image_payloads, extract_images_from_user_message, materialize_full,
    normalize_pair_for_commit, ui_thumb_jpeg,
};
use crate::config::PrivacyLevel;
use crate::enc_key::EncryptionKey;
use crate::history::crypto;
use crate::history::ops::page_history;
use crate::history::types::{
    BlobFormat, HeaderV1, ImageId, ImagePayloadV1, LogicalSnapshot, ManifestPair, ManifestV1,
    PairId, PairPayloadV1, SetId, SetPage, SetSnapshot, SetSummary, SetVersion, ThumbPayloadV1,
};
use crate::operation_receipt::Receipt;

/// The new set a fork creates; its history is a prefix of the source.
pub struct ForkSpec<'a> {
    pub set_id: SetId,
    pub version: SetVersion,
    pub display_name: &'a str,
    pub privacy_level: PrivacyLevel,
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(super) fn collect_prefix_keys<T>(table: &T, set_id: SetId) -> Result<Vec<Vec<u8>>, StoreError>
where
    T: ReadableTableMetadata + ReadableTable<&'static [u8], &'static [u8]>,
{
    let prefix = set_chunk_prefix(set_id);
    let mut keys = Vec::new();
    if let Some(end) = chunk_prefix_end(set_id) {
        let iter = table.range(prefix.as_slice()..end.as_slice())?;
        for entry in iter {
            let (k, _) = entry?;
            keys.push(k.value().to_vec());
        }
    }
    Ok(keys)
}

/// Meta of `set_id` as committed in `txn`, checked for ownership.
pub(super) fn read_meta(txn: &ReadTransaction, user_id: &str, set_id: SetId) -> Result<SetMetaValue, StoreError> {
    let table = txn.open_table(SETS_META)?;
    let row = table
        .get(set_id_key(set_id).as_slice())?
        .ok_or(StoreError::NotFound)?;
    let meta = SetMetaValue::decode(row.value())
        .ok_or(StoreError::Database("corrupt set meta".into()))?;
    if meta.user_id != user_id {
        return Err(StoreError::Forbidden);
    }
    Ok(meta)
}

pub(super) fn read_manifest(
    txn: &ReadTransaction,
    user_id: &str,
    set_id: SetId,
    version: SetVersion,
    key: &EncryptionKey,
) -> Result<ManifestV1, StoreError> {
    let table = txn.open_table(SETS_MANIFEST)?;
    let blob = table
        .get(set_id_key(set_id).as_slice())?
        .ok_or(StoreError::NotFound)?;
    let manifest = crypto::open_manifest_v1(user_id, set_id, version, blob.value(), key)?;
    Ok(manifest)
}

pub(super) fn read_policy(
    txn: &ReadTransaction,
    user_id: &str,
    set_id: SetId,
    key: &EncryptionKey,
) -> Result<PrivacyLevel, StoreError> {
    let table = txn.open_table(SETS_POLICY)?;
    let level = match table.get(set_id_key(set_id).as_slice())? {
        Some(blob) => crypto::open_policy_v1(user_id, set_id, blob.value(), key)?,
        None => PrivacyLevel::default_chat(),
    };
    Ok(level)
}

impl RedbHistoryStore {
    pub fn load_logical(
        &self,
        user_id: &str,
        set_id: SetId,
        key: &EncryptionKey,
    ) -> Result<LogicalSnapshot, StoreError> {
        let txn = self.db.begin_read()?;
        let meta = read_meta(&txn, user_id, set_id)?;
        if !meta.blob_format.is_chunked() {
            let snap = Self::load_whole_blob(&txn, user_id, set_id, &meta, key)?;
            return Ok(LogicalSnapshot::from_normalized(snap));
        }
        let (snap, _, _) = Self::load_chunked_window(&txn, user_id, set_id, &meta, key, |total| 0..total)?;
        Ok(LogicalSnapshot::from_normalized(snap))
    }

    /// Header, name, policy and manifest plus only the pairs in the range
    /// `window` picks from the pair count, all read in `txn` (the one that
    /// produced `meta`). The snapshot's `history` and `pair_ids` hold just
    /// that range.
    fn load_chunked_window(
        txn: &ReadTransaction,
        user_id: &str,
        set_id: SetId,
        meta: &SetMetaValue,
        key: &EncryptionKey,
        window: impl FnOnce(usize) -> std::ops::Range<usize>,
    ) -> Result<(SetSnapshot, ManifestV1, std::ops::Range<usize>), StoreError> {
        let id_key = set_id_key(set_id);
        let header_table = txn.open_table(SETS_HEADER)?;
        let manifest_table = txn.open_table(SETS_MANIFEST)?;
        let pair_table = txn.open_table(PAIR_BLOBS)?;
        let preserved = txn.open_table(PRESERVED_BLOBS)?;
        let name_table = txn.open_table(SETS_NAME)?;

        let manifest_blob = manifest_table
            .get(id_key.as_slice())?
            .ok_or(StoreError::NotFound)?;
        let manifest =
            crypto::open_manifest_v1(user_id, set_id, meta.version, manifest_blob.value(), key)?;
        let header_blob = header_table
            .get(id_key.as_slice())?
            .ok_or(StoreError::NotFound)?;
        let header = crypto::open_header_v1(
            user_id,
            manifest.header_sealed_in.unwrap_or(set_id),
            meta.header_generation,
            header_blob.value(),
            key,
        )?;
        let display_name = match name_table.get(id_key.as_slice())? {
            Some(blob) => crypto::open_name_v1(user_id, set_id, blob.value(), key)?,
            None => String::new(),
        };

        let total = manifest.pairs.len();
        let wanted = window(total);
        let start = wanted.start.min(total);
        let range = start..wanted.end.clamp(start, total);
        let mut history = Vec::with_capacity(range.len());
        let mut pair_ids = Vec::with_capacity(range.len());
        for entry in &manifest.pairs[range.clone()] {
            let origin = manifest.sealed_in(set_id, entry.pair_id.as_uuid());
            let pair_blob = shared::read_blob(
                &pair_table,
                &preserved,
                Kind::Pair,
                set_id,
                origin,
                entry.pair_id.as_uuid(),
                entry.generation,
            )?
            .ok_or(StoreError::NotFound)?;
            let pair = crypto::open_pair_v1(
                user_id,
                origin,
                entry.pair_id,
                entry.generation,
                &pair_blob,
                key,
            )?;
            history.push((pair.user, pair.assistant));
            pair_ids.push(entry.pair_id);
        }

        let snapshot = SetSnapshot {
            set_id,
            version: meta.version,
            display_name,
            memory: header.memory,
            system_prompt: header.system_prompt,
            history,
            pair_ids,
            is_default: meta.is_default,
            privacy_level: read_policy(txn, user_id, set_id, key)?,
        };
        Ok((snapshot, manifest, range))
    }

    /// The whole chunked set with full images, all read in `txn` (the one
    /// that produced `meta`), so pairs and images come from one commit.
    pub(super) fn load_chunked_snapshot(
        txn: &ReadTransaction,
        user_id: &str,
        set_id: SetId,
        meta: &SetMetaValue,
        key: &EncryptionKey,
    ) -> Result<SetSnapshot, StoreError> {
        let (mut snap, manifest, _) = Self::load_chunked_window(txn, user_id, set_id, meta, key, |total| 0..total)?;
        let images = Self::images_for_entries(txn, user_id, set_id, &manifest, &manifest.pairs, key)?;
        for (user, _) in &mut snap.history {
            *user = materialize_full(user, &images);
        }
        Ok(snap)
    }

    /// Expand a cached logical snapshot into the public materialized DTO.
    /// The cache entry is never mutated: callers get an owned copy. When a
    /// commit has moved the set past `logical.version`, the current commit is
    /// loaded whole from this read transaction instead, so pair text and
    /// images always come from one version.
    pub fn materialize_snapshot(
        &self,
        user_id: &str,
        logical: &LogicalSnapshot,
        key: &EncryptionKey,
    ) -> Result<SetSnapshot, StoreError> {
        let inner = logical.as_snapshot();
        if inner.pair_ids.is_empty() {
            return Ok(inner.clone());
        }
        let txn = self.db.begin_read()?;
        let meta = read_meta(&txn, user_id, inner.set_id)?;
        if meta.version != inner.version {
            if meta.blob_format.is_chunked() {
                return Self::load_chunked_snapshot(&txn, user_id, inner.set_id, &meta, key);
            }
            return Self::load_whole_blob(&txn, user_id, inner.set_id, &meta, key);
        }
        if !meta.blob_format.is_chunked() {
            return Ok(inner.clone());
        }
        let manifest = read_manifest(&txn, user_id, inner.set_id, meta.version, key)?;
        let images = Self::images_for_entries(&txn, user_id, inner.set_id, &manifest, &manifest.pairs, key)?;
        let mut snap = inner.clone();
        for (user, _) in &mut snap.history {
            *user = materialize_full(user, &images);
        }
        Ok(snap)
    }

    pub fn load_manifest(
        &self,
        user_id: &str,
        set_id: SetId,
        version: SetVersion,
        key: &EncryptionKey,
    ) -> Result<ManifestV1, StoreError> {
        let txn = self.db.begin_read()?;
        read_meta(&txn, user_id, set_id)?;
        read_manifest(&txn, user_id, set_id, version, key)
    }

    pub fn load_image_by_id(
        &self,
        user_id: &str,
        set_id: SetId,
        image_id: ImageId,
        key: &EncryptionKey,
    ) -> Result<Option<ImagePayloadV1>, StoreError> {
        let txn = self.db.begin_read()?;
        let sealed_in = Self::image_sealed_in(&txn, user_id, set_id, image_id, key)?;
        Self::open_image(&txn, user_id, set_id, sealed_in, image_id, key)
    }

    /// Set holding (and bound into the AAD of) one image/thumb of a chunked set.
    fn image_sealed_in(
        txn: &ReadTransaction,
        user_id: &str,
        set_id: SetId,
        image_id: ImageId,
        key: &EncryptionKey,
    ) -> Result<SetId, StoreError> {
        let meta = read_meta(txn, user_id, set_id)?;
        if !meta.blob_format.is_chunked() {
            return Ok(set_id);
        }
        let manifest = read_manifest(txn, user_id, set_id, meta.version, key)?;
        Ok(manifest.sealed_in(set_id, image_id.as_uuid()))
    }

    fn open_image(
        txn: &ReadTransaction,
        user_id: &str,
        set_id: SetId,
        sealed_in: SetId,
        image_id: ImageId,
        key: &EncryptionKey,
    ) -> Result<Option<ImagePayloadV1>, StoreError> {
        let blob = shared::read_blob(
            &txn.open_table(IMAGE_BLOBS)?,
            &txn.open_table(PRESERVED_BLOBS)?,
            Kind::Image,
            set_id,
            sealed_in,
            image_id.as_uuid(),
            0,
        )?;
        match blob {
            Some(blob) => Ok(Some(crypto::open_image_v1(
                user_id, sealed_in, image_id, &blob, key,
            )?)),
            None => Ok(None),
        }
    }

    fn images_for_entries(
        txn: &ReadTransaction,
        user_id: &str,
        set_id: SetId,
        manifest: &ManifestV1,
        entries: &[ManifestPair],
        key: &EncryptionKey,
    ) -> Result<HashMap<ImageId, (String, Vec<u8>)>, StoreError> {
        let mut images = HashMap::new();
        for entry in entries {
            for image_id in &entry.image_ids {
                let sealed_in = manifest.sealed_in(set_id, image_id.as_uuid());
                if let Some(payload) = Self::open_image(txn, user_id, set_id, sealed_in, *image_id, key)? {
                    images.insert(*image_id, (payload.mime, payload.bytes));
                }
            }
        }
        Ok(images)
    }

    pub fn load_thumb_by_id(
        &self,
        user_id: &str,
        set_id: SetId,
        image_id: ImageId,
        key: &EncryptionKey,
    ) -> Result<Option<(String, Vec<u8>)>, StoreError> {
        let txn = self.db.begin_read()?;
        let sealed_in = Self::image_sealed_in(&txn, user_id, set_id, image_id, key)?;
        Self::open_thumb(&txn, user_id, set_id, sealed_in, image_id, key)
    }

    fn open_thumb(
        txn: &ReadTransaction,
        user_id: &str,
        set_id: SetId,
        sealed_in: SetId,
        image_id: ImageId,
        key: &EncryptionKey,
    ) -> Result<Option<(String, Vec<u8>)>, StoreError> {
        let blob = shared::read_blob(
            &txn.open_table(THUMB_BLOBS)?,
            &txn.open_table(PRESERVED_BLOBS)?,
            Kind::Thumb,
            set_id,
            sealed_in,
            image_id.as_uuid(),
            0,
        )?;
        match blob {
            Some(blob) => {
                let payload = crypto::open_thumb_v1(user_id, sealed_in, image_id, &blob, key)?;
                Ok(Some((payload.mime, payload.bytes)))
            }
            None => Ok(None),
        }
    }

    pub fn load_page(
        &self,
        user_id: &str,
        set_id: SetId,
        key: &EncryptionKey,
        limit: Option<usize>,
        before: Option<usize>,
        thumbnails: bool,
    ) -> Result<SetPage, StoreError> {
        let txn = self.db.begin_read()?;
        let meta = read_meta(&txn, user_id, set_id)?;
        if !meta.blob_format.is_chunked() {
            let snap = Self::load_whole_blob(&txn, user_id, set_id, &meta, key)?;
            let page = page_history(snap.history.len(), limit, before);
            let mut history = page.slice(&snap.history).to_vec();
            if thumbnails {
                for (user, _) in &mut history {
                    *user = defer_image_payloads(user);
                }
            }
            return Ok(SetPage {
                set_id,
                version: snap.version,
                display_name: snap.display_name,
                memory: snap.memory,
                system_prompt: snap.system_prompt,
                is_default: snap.is_default,
                privacy_level: snap.privacy_level,
                history,
                history_start: page.start,
                history_total: page.total,
                has_more: page.has_more,
            });
        }

        let (logical, manifest, range) = Self::load_chunked_window(&txn, user_id, set_id, &meta, key, |total| {
            let page = page_history(total, limit, before);
            page.start..page.end
        })?;
        let page = page_history(manifest.pairs.len(), limit, before);
        let window = &manifest.pairs[range];
        let slice = &logical.history;

        let history = if thumbnails {
            // Text only — client fetches thumbs via GET /history_image?size=thumb.
            slice
                .iter()
                .map(|(u, a)| (defer_image_payloads(u), a.clone()))
                .collect()
        } else {
            let images = Self::images_for_entries(&txn, user_id, set_id, &manifest, window, key)?;
            slice
                .iter()
                .map(|(u, a)| (materialize_full(u, &images), a.clone()))
                .collect()
        };

        Ok(SetPage {
            set_id,
            version: logical.version,
            display_name: logical.display_name,
            memory: logical.memory,
            system_prompt: logical.system_prompt,
            is_default: logical.is_default,
            privacy_level: logical.privacy_level,
            history,
            history_start: page.start,
            history_total: manifest.pairs.len(),
            has_more: page.has_more,
        })
    }

    pub fn load_pair(
        &self,
        user_id: &str,
        set_id: SetId,
        pair_index: usize,
        key: &EncryptionKey,
    ) -> Result<(SetVersion, (String, String)), StoreError> {
        let txn = self.db.begin_read()?;
        let meta = read_meta(&txn, user_id, set_id)?;
        if !meta.blob_format.is_chunked() {
            let snap = Self::load_whole_blob(&txn, user_id, set_id, &meta, key)?;
            let pair = snap
                .history
                .get(pair_index)
                .cloned()
                .ok_or(StoreError::InvalidInput)?;
            return Ok((snap.version, pair));
        }
        let (logical, manifest, _) = Self::load_chunked_window(&txn, user_id, set_id, &meta, key, |_| {
            pair_index..pair_index.saturating_add(1)
        })?;
        let (user, assistant) = logical
            .history
            .into_iter()
            .next()
            .ok_or(StoreError::InvalidInput)?;
        let entry = manifest
            .pairs
            .get(pair_index)
            .ok_or(StoreError::InvalidInput)?;
        let images =
            Self::images_for_entries(&txn, user_id, set_id, &manifest, std::slice::from_ref(entry), key)?;
        Ok((
            logical.version,
            (materialize_full(&user, &images), assistant),
        ))
    }

    pub fn load_image(
        &self,
        user_id: &str,
        set_id: SetId,
        pair_index: usize,
        image_index: usize,
        key: &EncryptionKey,
    ) -> Result<(String, Vec<u8>), StoreError> {
        let txn = self.db.begin_read()?;
        let meta = read_meta(&txn, user_id, set_id)?;
        if !meta.blob_format.is_chunked() {
            let snap = Self::load_whole_blob(&txn, user_id, set_id, &meta, key)?;
            let pair = snap
                .history
                .get(pair_index)
                .ok_or(StoreError::InvalidInput)?;
            let payload = crate::chat_images::nth_image_data_url(&pair.0, image_index)
                .and_then(|url| crate::chat_images::decode_image_data_url(&url))
                .ok_or(StoreError::NotFound)?;
            return Ok(payload);
        }
        let manifest = read_manifest(&txn, user_id, set_id, meta.version, key)?;
        let entry = manifest
            .pairs
            .get(pair_index)
            .ok_or(StoreError::InvalidInput)?;
        let image_id = entry
            .image_ids
            .get(image_index)
            .copied()
            .ok_or(StoreError::NotFound)?;
        let sealed_in = manifest.sealed_in(set_id, image_id.as_uuid());
        let payload = Self::open_image(&txn, user_id, set_id, sealed_in, image_id, key)?
            .ok_or(StoreError::NotFound)?;
        Ok((payload.mime, payload.bytes))
    }

    /// One UI thumbnail. Decrypts `THUMB_BLOBS` only; falls back to resizing the
    /// full image if the thumb row is missing.
    pub fn load_thumb(
        &self,
        user_id: &str,
        set_id: SetId,
        pair_index: usize,
        image_index: usize,
        key: &EncryptionKey,
    ) -> Result<(String, Vec<u8>), StoreError> {
        let txn = self.db.begin_read()?;
        let meta = read_meta(&txn, user_id, set_id)?;
        if !meta.blob_format.is_chunked() {
            let (mime, bytes) = self.load_image(user_id, set_id, pair_index, image_index, key)?;
            if let Some(jpeg) = ui_thumb_jpeg(&bytes) {
                return Ok(("image/jpeg".into(), jpeg));
            }
            return Ok((mime, bytes));
        }
        let manifest = read_manifest(&txn, user_id, set_id, meta.version, key)?;
        let entry = manifest
            .pairs
            .get(pair_index)
            .ok_or(StoreError::InvalidInput)?;
        let image_id = entry
            .image_ids
            .get(image_index)
            .copied()
            .ok_or(StoreError::NotFound)?;
        let sealed_in = manifest.sealed_in(set_id, image_id.as_uuid());
        if let Some(thumb) = Self::open_thumb(&txn, user_id, set_id, sealed_in, image_id, key)? {
            return Ok(thumb);
        }
        if let Some(img) = Self::open_image(&txn, user_id, set_id, sealed_in, image_id, key)? {
            if let Some(jpeg) = ui_thumb_jpeg(&img.bytes) {
                return Ok(("image/jpeg".into(), jpeg));
            }
            return Ok((img.mime, img.bytes));
        }
        Err(StoreError::NotFound)
    }

    /// Split a v0/v1 whole-set blob into chunks in one write transaction.
    pub fn migrate_set_to_chunks(
        &self,
        user_id: &str,
        set_id: SetId,
        key: &EncryptionKey,
    ) -> Result<bool, StoreError> {
        let meta = self.load_meta(user_id, set_id)?;
        if meta.blob_format.is_chunked() {
            return Ok(false);
        }
        let started = std::time::Instant::now();
        let snap = self.load_snapshot(user_id, set_id, key)?;
        let src_bytes: usize = snap.history.iter().map(|(u, a)| u.len() + a.len()).sum();

        let header = HeaderV1 {
            memory: snap.memory.clone(),
            system_prompt: snap.system_prompt.clone(),
        };
        let header_blob = crypto::seal_header_v1(user_id, set_id, 0, &header, key)?;
        let name_blob = crypto::seal_name_v1(user_id, set_id, &snap.display_name, key)?;

        let mut sealed_pairs = Vec::new();
        let mut sealed_images = Vec::new();
        let mut sealed_thumbs = Vec::new();
        let mut manifest_pairs = Vec::new();

        for (user, assistant) in &snap.history {
            let pair_id = PairId::new();
            let (ref_user, imgs) = extract_images_from_user_message(user);
            let image_ids: Vec<ImageId> = imgs.iter().map(|i| i.image_id).collect();
            for img in imgs {
                seal_extracted(
                    user_id,
                    set_id,
                    &img,
                    key,
                    &mut sealed_images,
                    &mut sealed_thumbs,
                )?;
            }
            let payload = PairPayloadV1 {
                user: ref_user,
                assistant: assistant.clone(),
            };
            let blob = crypto::seal_pair_v1(user_id, set_id, pair_id, 0, &payload, key)?;
            sealed_pairs.push((pair_id, blob));
            manifest_pairs.push(ManifestPair {
                pair_id,
                generation: 0,
                image_ids,
            });
        }

        let image_count = sealed_images.len();
        let manifest = ManifestV1 {
            pairs: manifest_pairs,
            ..ManifestV1::default()
        };
        let manifest_blob =
            crypto::seal_manifest_v1(user_id, set_id, meta.version, &manifest, key)?;

        let mut new_meta = meta.clone();
        new_meta.blob_format = BlobFormat::AeadChunkedV2;
        new_meta.header_generation = 0;
        new_meta.pair_count = Some(manifest.pairs.len() as u32);
        let meta_bytes = new_meta.encode();
        let id_key = set_id_key(set_id);

        let txn = self.db.begin_write()?;
        {
            let mut meta_table = txn.open_table(SETS_META)?;
            let current = {
                let existing = meta_table
                    .get(id_key.as_slice())?
                    .ok_or(StoreError::NotFound)?;
                SetMetaValue::decode(existing.value())
                    .ok_or(StoreError::Database("corrupt set meta".into()))?
            };
            if current.blob_format.is_chunked() {
                return Ok(false);
            }
            if current.version != meta.version {
                return Err(StoreError::Conflict {
                    current: current.version,
                });
            }
            meta_table.insert(id_key.as_slice(), meta_bytes.as_slice())?;

            let mut header_table = txn.open_table(SETS_HEADER)?;
            header_table.insert(id_key.as_slice(), header_blob.as_slice())?;
            let mut manifest_table = txn.open_table(SETS_MANIFEST)?;
            manifest_table.insert(id_key.as_slice(), manifest_blob.as_slice())?;
            let mut name_table = txn.open_table(SETS_NAME)?;
            name_table.insert(id_key.as_slice(), name_blob.as_slice())?;

            let mut pair_table = txn.open_table(PAIR_BLOBS)?;
            for (pair_id, blob) in &sealed_pairs {
                let ck = chunk_key(set_id, pair_id.as_uuid());
                pair_table.insert(ck.as_slice(), blob.as_slice())?;
            }
            let mut image_table = txn.open_table(IMAGE_BLOBS)?;
            for (image_id, blob) in &sealed_images {
                let ck = chunk_key(set_id, image_id.as_uuid());
                image_table.insert(ck.as_slice(), blob.as_slice())?;
            }
            let mut thumb_table = txn.open_table(THUMB_BLOBS)?;
            for (image_id, blob) in &sealed_thumbs {
                let ck = chunk_key(set_id, image_id.as_uuid());
                thumb_table.insert(ck.as_slice(), blob.as_slice())?;
            }
            let mut blob_table = txn.open_table(SETS_BLOB)?;
            blob_table.remove(id_key.as_slice())?;
        }
        txn.commit()?;

        tracing::info!(
            %set_id,
            pair_count = manifest.pairs.len(),
            image_count,
            src_bytes,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "history_chunk_migrate"
        );
        Ok(true)
    }

    /// Create `fork` as a new chunked set holding the first `pair_count` pairs
    /// of `source_id` at `source_version`.
    ///
    /// Copy-on-write: the fork's manifest points at the source's sealed
    /// pair/image/thumb blobs and the header ciphertext is copied verbatim, so
    /// no history payload is opened, copied or sealed. Only the fork's own
    /// manifest, name and policy are sealed. A `receipt` commits in the same
    /// transaction.
    pub fn create_chunked_fork(
        &self,
        user_id: &str,
        source_id: SetId,
        source_version: SetVersion,
        pair_count: usize,
        fork: &ForkSpec<'_>,
        key: &EncryptionKey,
        receipt: Option<&Receipt>,
    ) -> Result<SetSummary, StoreError> {
        let set_id = fork.set_id;
        let name_blob = crypto::seal_name_v1(user_id, set_id, fork.display_name, key)?;
        let policy_blob = crypto::seal_policy_v1(user_id, set_id, fork.privacy_level, key)?;
        let sealed_receipt = receipt
            .map(|receipt| receipt.seal(user_id, key).map_err(|_| StoreError::Crypto))
            .transpose()?;
        let now = now_millis();
        let id_key = set_id_key(set_id);
        let source_key = set_id_key(source_id);

        // Read the source inside the write transaction: the references below
        // must be in place before the source can next overwrite a blob.
        let txn = self.db.begin_write()?;
        {
            let mut meta_table = txn.open_table(SETS_META)?;
            let source_meta = meta_table
                .get(source_key.as_slice())?
                .and_then(|value| SetMetaValue::decode(value.value()))
                .ok_or(StoreError::NotFound)?;
            if source_meta.user_id != user_id {
                return Err(StoreError::Forbidden);
            }
            if source_meta.version != source_version || !source_meta.blob_format.is_chunked() {
                return Err(StoreError::Conflict {
                    current: source_meta.version,
                });
            }
            if meta_table.get(id_key.as_slice())?.is_some() {
                return Err(StoreError::InvalidInput);
            }
            let source_manifest = {
                let table = txn.open_table(SETS_MANIFEST)?;
                let blob = table
                    .get(source_key.as_slice())?
                    .ok_or(StoreError::NotFound)?;
                crypto::open_manifest_v1(
                    user_id,
                    source_id,
                    source_meta.version,
                    blob.value(),
                    key,
                )?
            };
            if pair_count == 0 || pair_count > source_manifest.pairs.len() {
                return Err(StoreError::InvalidInput);
            }
            let header_blob = txn
                .open_table(SETS_HEADER)?
                .get(source_key.as_slice())?
                .ok_or(StoreError::NotFound)?
                .value()
                .to_vec();

            let mut manifest = ManifestV1 {
                pairs: source_manifest.pairs[..pair_count].to_vec(),
                sealed_in: Default::default(),
                header_sealed_in: Some(source_manifest.header_sealed_in.unwrap_or(source_id)),
            };
            for entry in &manifest.pairs {
                let pair_origin = source_manifest.sealed_in(source_id, entry.pair_id.as_uuid());
                manifest.sealed_in.insert(entry.pair_id.as_uuid(), pair_origin);
                shared::add_ref(
                    &txn,
                    set_id,
                    &SharedRef {
                        kind: Kind::Pair,
                        origin: pair_origin,
                        id: entry.pair_id.as_uuid(),
                        generation: entry.generation,
                    },
                )?;
                for image_id in &entry.image_ids {
                    let image_origin = source_manifest.sealed_in(source_id, image_id.as_uuid());
                    manifest.sealed_in.insert(image_id.as_uuid(), image_origin);
                    shared::add_ref(
                        &txn,
                        set_id,
                        &SharedRef {
                            kind: Kind::Image,
                            origin: image_origin,
                            id: image_id.as_uuid(),
                            generation: 0,
                        },
                    )?;
                }
            }
            let manifest_blob =
                crypto::seal_manifest_v1(user_id, set_id, fork.version, &manifest, key)?;
            let meta = SetMetaValue {
                user_id: user_id.to_owned(),
                version: fork.version,
                created_at: now,
                updated_at: now,
                is_default: false,
                blob_format: BlobFormat::AeadChunkedV2,
                header_generation: source_meta.header_generation,
                pair_count: Some(pair_count as u32),
            };

            meta_table.insert(id_key.as_slice(), meta.encode().as_slice())?;
            txn.open_table(SETS_HEADER)?
                .insert(id_key.as_slice(), header_blob.as_slice())?;
            txn.open_table(SETS_MANIFEST)?
                .insert(id_key.as_slice(), manifest_blob.as_slice())?;
            txn.open_table(SETS_NAME)?
                .insert(id_key.as_slice(), name_blob.as_slice())?;
            txn.open_table(SETS_POLICY)?
                .insert(id_key.as_slice(), policy_blob.as_slice())?;
            txn.open_table(USER_SETS)?
                .insert(user_set_key(user_id, set_id).as_slice(), now)?;
        }
        if let (Some(receipt), Some(sealed)) = (receipt, sealed_receipt) {
            Self::purge_fork_receipts(&txn, receipt.created_at)?;
            let receipt_id = format!("{user_id}:{}", receipt.operation_id.as_str());
            txn.open_table(FORK_RECEIPT_TIMES)?
                .insert(receipt_id.as_str(), receipt.created_at)?;
            txn.open_table(FORK_RECEIPTS)?
                .insert(receipt_id.as_str(), sealed.as_slice())?;
        }
        txn.commit()?;
        Ok(SetSummary {
            set_id,
            version: fork.version,
            display_name: fork.display_name.to_owned(),
            created_at: now,
            updated_at: now,
            is_default: false,
            privacy_level: fork.privacy_level,
        })
    }

    /// CAS commit of a chunked snapshot. Normalizes pair texts to
    /// `[IMAGE:img:…]` refs **in place** (single `normalize_pair_for_commit`
    /// pass, no re-decode) and returns the sealed logical shape for the cache
    /// together with the new version.
    pub fn commit_chunked(
        &self,
        user_id: &str,
        expected: SetVersion,
        mut snapshot: SetSnapshot,
        key: &EncryptionKey,
        known: Option<&SetSnapshot>,
    ) -> Result<(SetVersion, LogicalSnapshot), StoreError> {
        let set_id = snapshot.set_id;
        if snapshot.pair_ids.len() != snapshot.history.len() {
            return Err(StoreError::InvalidInput);
        }
        let new_version = expected.next();
        if new_version.get() == expected.get() {
            return Err(StoreError::InvalidInput);
        }

        // Every pre-read comes from one commit, so a racing commit shows up as
        // a version mismatch (here or at the CAS below), never as a manifest,
        // header or pair opened against another version's AAD.
        let txn = self.db.begin_read()?;
        let current_meta = read_meta(&txn, user_id, set_id)?;
        let durable_policy = read_policy(&txn, user_id, set_id, key)?;
        if current_meta.user_id != user_id {
            return Err(StoreError::Forbidden);
        }
        if current_meta.version != expected {
            return Err(StoreError::Conflict {
                current: current_meta.version,
            });
        }

        let old_manifest = if current_meta.blob_format.is_chunked() {
            read_manifest(&txn, user_id, set_id, current_meta.version, key)?
        } else {
            ManifestV1::default()
        };
        let old_by_id: HashMap<PairId, &ManifestPair> =
            old_manifest.pairs.iter().map(|p| (p.pair_id, p)).collect();
        // Plaintext already known at `expected` (CAS-checked above) stands in
        // for decrypting each stored pair.
        let known_by_id: HashMap<PairId, &(String, String)> = known
            .filter(|k| k.set_id == set_id && k.version == expected && k.pair_ids.len() == k.history.len())
            .map(|k| k.pair_ids.iter().copied().zip(k.history.iter()).collect())
            .unwrap_or_default();

        let old_header = if current_meta.blob_format.is_chunked() {
            let table = txn.open_table(SETS_HEADER)?;
            let blob = table
                .get(set_id_key(set_id).as_slice())?
                .ok_or(StoreError::NotFound)?;
            crypto::open_header_v1(
                user_id,
                old_manifest.header_sealed_in.unwrap_or(set_id),
                current_meta.header_generation,
                blob.value(),
                key,
            )?
        } else {
            HeaderV1 {
                memory: snapshot.memory.clone(),
                system_prompt: snapshot.system_prompt.clone(),
            }
        };

        let header_changed = old_header.memory != snapshot.memory
            || old_header.system_prompt != snapshot.system_prompt;
        let header_generation = if header_changed {
            current_meta.header_generation.saturating_add(1)
        } else {
            current_meta.header_generation
        };
        let new_header = HeaderV1 {
            memory: snapshot.memory.clone(),
            system_prompt: snapshot.system_prompt.clone(),
        };

        let mut new_manifest_pairs = Vec::with_capacity(snapshot.history.len());
        let mut pair_writes: Vec<(PairId, Vec<u8>)> = Vec::new();
        let mut image_writes: Vec<(ImageId, Vec<u8>)> = Vec::new();
        let mut thumb_writes: Vec<(ImageId, Vec<u8>)> = Vec::new();
        let mut delete_pair_ids: HashSet<PairId> = old_by_id.keys().copied().collect();
        let mut delete_image_ids: HashSet<ImageId> = HashSet::new();

        for idx in 0..snapshot.history.len() {
            let pair_id = snapshot.pair_ids[idx];
            delete_pair_ids.remove(&pair_id);
            let norm = {
                let stored_ids = old_by_id
                    .get(&pair_id)
                    .map(|p| p.image_ids.as_slice())
                    .unwrap_or(&[]);
                normalize_pair_for_commit(&snapshot.history[idx].0, stored_ids)
            };
            for dropped in &norm.dropped_image_ids {
                delete_image_ids.insert(*dropped);
            }
            for img in &norm.new_images {
                seal_extracted(
                    user_id,
                    set_id,
                    img,
                    key,
                    &mut image_writes,
                    &mut thumb_writes,
                )?;
            }
            let generation = match old_by_id.get(&pair_id) {
                Some(old) => {
                    let unchanged = match known_by_id.get(&pair_id) {
                        Some((user, assistant)) => {
                            *user == norm.user && *assistant == snapshot.history[idx].1
                        }
                        None => {
                            let origin = old_manifest.sealed_in(set_id, pair_id.as_uuid());
                            let blob = shared::read_blob(
                                &txn.open_table(PAIR_BLOBS)?,
                                &txn.open_table(PRESERVED_BLOBS)?,
                                Kind::Pair,
                                set_id,
                                origin,
                                pair_id.as_uuid(),
                                old.generation,
                            )?
                            .ok_or(StoreError::NotFound)?;
                            let stored = crypto::open_pair_v1(
                                user_id,
                                origin,
                                pair_id,
                                old.generation,
                                &blob,
                                key,
                            )?;
                            stored.user == norm.user && stored.assistant == snapshot.history[idx].1
                        }
                    };
                    if unchanged {
                        // Already durable: keep ciphertext, record the ref shape.
                        snapshot.history[idx].0 = norm.user;
                        new_manifest_pairs.push(ManifestPair {
                            pair_id,
                            generation: old.generation,
                            image_ids: norm.image_ids,
                        });
                        continue;
                    }
                    old.generation.saturating_add(1)
                }
                None => 0,
            };
            let payload = PairPayloadV1 {
                user: norm.user,
                assistant: snapshot.history[idx].1.clone(),
            };
            let blob = crypto::seal_pair_v1(user_id, set_id, pair_id, generation, &payload, key)?;
            pair_writes.push((pair_id, blob));
            // Move the sealed ref text back: no second copy of the user string.
            snapshot.history[idx].0 = payload.user;
            new_manifest_pairs.push(ManifestPair {
                pair_id,
                generation,
                image_ids: norm.image_ids,
            });
        }

        for removed in &delete_pair_ids {
            if let Some(old) = old_by_id.get(removed) {
                for id in &old.image_ids {
                    delete_image_ids.insert(*id);
                }
            }
        }

        // Unchanged pairs and images keep pointing at their origin; anything
        // sealed by this commit lives in this set.
        let rewritten: HashSet<Uuid> = pair_writes
            .iter()
            .map(|(id, _)| id.as_uuid())
            .chain(image_writes.iter().map(|(id, _)| id.as_uuid()))
            .collect();
        let mut sealed_in = std::collections::BTreeMap::new();
        for entry in &new_manifest_pairs {
            let ids = std::iter::once(entry.pair_id.as_uuid())
                .chain(entry.image_ids.iter().map(|id| id.as_uuid()));
            for id in ids {
                if let Some(origin) = old_manifest.sealed_in.get(&id) {
                    if !rewritten.contains(&id) {
                        sealed_in.insert(id, *origin);
                    }
                }
            }
        }
        let manifest = ManifestV1 {
            pairs: new_manifest_pairs,
            sealed_in,
            header_sealed_in: None,
        };
        let released: Vec<SharedRef> = {
            let kept = shared_refs(&manifest);
            shared_refs(&old_manifest)
                .into_iter()
                .filter(|r| !kept.contains(r))
                .collect()
        };
        let header_blob =
            crypto::seal_header_v1(user_id, set_id, header_generation, &new_header, key)?;
        let manifest_blob = crypto::seal_manifest_v1(user_id, set_id, new_version, &manifest, key)?;
        let name_blob = crypto::seal_name_v1(user_id, set_id, &snapshot.display_name, key)?;
        let policy_blob = crypto::seal_policy_v1(
            user_id,
            set_id,
            crate::config::PrivacyLevel::default_chat(),
            key,
        )?;
        let now = now_millis();
        let id_key = set_id_key(set_id);
        let new_meta = SetMetaValue {
            user_id: user_id.to_owned(),
            version: new_version,
            created_at: current_meta.created_at,
            updated_at: now,
            is_default: current_meta.is_default,
            blob_format: BlobFormat::AeadChunkedV2,
            header_generation,
            pair_count: Some(manifest.pairs.len() as u32),
        };
        let meta_bytes = new_meta.encode();

        drop(txn);
        let txn = self.db.begin_write()?;
        {
            let mut meta_table = txn.open_table(SETS_META)?;
            let existing = {
                let row = meta_table
                    .get(id_key.as_slice())?
                    .ok_or(StoreError::NotFound)?;
                SetMetaValue::decode(row.value())
                    .ok_or(StoreError::Database("corrupt set meta".into()))?
            };
            if existing.user_id != user_id {
                return Err(StoreError::Forbidden);
            }
            if existing.version != expected {
                return Err(StoreError::Conflict {
                    current: existing.version,
                });
            }
            meta_table.insert(id_key.as_slice(), meta_bytes.as_slice())?;

            let mut header_table = txn.open_table(SETS_HEADER)?;
            header_table.insert(id_key.as_slice(), header_blob.as_slice())?;
            let mut manifest_table = txn.open_table(SETS_MANIFEST)?;
            manifest_table.insert(id_key.as_slice(), manifest_blob.as_slice())?;
            let mut name_table = txn.open_table(SETS_NAME)?;
            name_table.insert(id_key.as_slice(), name_blob.as_slice())?;
            let mut policy_table = txn.open_table(super::tables::SETS_POLICY)?;
            if policy_table.get(id_key.as_slice())?.is_none() {
                policy_table.insert(id_key.as_slice(), policy_blob.as_slice())?;
            }

            // Own blobs only: shared ones are released below, never deleted.
            let own = |id: Uuid| !old_manifest.sealed_in.contains_key(&id);
            for (pair_id, _) in &pair_writes {
                shared::preserve(&txn, Kind::Pair, set_id, pair_id.as_uuid())?;
            }
            for pair_id in delete_pair_ids.iter().filter(|id| own(id.as_uuid())) {
                shared::preserve(&txn, Kind::Pair, set_id, pair_id.as_uuid())?;
            }
            for image_id in delete_image_ids.iter().filter(|id| own(id.as_uuid())) {
                shared::preserve(&txn, Kind::Image, set_id, image_id.as_uuid())?;
            }
            let mut pair_table = txn.open_table(PAIR_BLOBS)?;
            for (pair_id, blob) in &pair_writes {
                let ck = chunk_key(set_id, pair_id.as_uuid());
                pair_table.insert(ck.as_slice(), blob.as_slice())?;
            }
            for pair_id in delete_pair_ids.iter().filter(|id| own(id.as_uuid())) {
                let ck = chunk_key(set_id, pair_id.as_uuid());
                pair_table.remove(ck.as_slice())?;
            }
            let mut image_table = txn.open_table(IMAGE_BLOBS)?;
            let mut thumb_table = txn.open_table(THUMB_BLOBS)?;
            for (image_id, blob) in &image_writes {
                let ck = chunk_key(set_id, image_id.as_uuid());
                image_table.insert(ck.as_slice(), blob.as_slice())?;
            }
            for (image_id, blob) in &thumb_writes {
                let ck = chunk_key(set_id, image_id.as_uuid());
                thumb_table.insert(ck.as_slice(), blob.as_slice())?;
            }
            for image_id in delete_image_ids.iter().filter(|id| own(id.as_uuid())) {
                let ck = chunk_key(set_id, image_id.as_uuid());
                image_table.remove(ck.as_slice())?;
                thumb_table.remove(ck.as_slice())?;
            }
            drop((pair_table, image_table, thumb_table));
            for r in &released {
                shared::release_ref(&txn, set_id, r)?;
            }

            let mut user_table = txn.open_table(USER_SETS)?;
            user_table.insert(user_set_key(user_id, set_id).as_slice(), now)?;
            let mut blob_table = txn.open_table(SETS_BLOB)?;
            blob_table.remove(id_key.as_slice())?;
        }
        txn.commit()?;
        debug!(%set_id, version = new_version.get(), "history chunked set committed");
        snapshot.version = new_version;
        // Content commits never flip lifecycle `is_default`; the cached logical
        // shape must carry the durable flag, not the caller's working copy.
        snapshot.is_default = current_meta.is_default;
        snapshot.privacy_level = durable_policy;
        Ok((new_version, LogicalSnapshot::from_normalized(snapshot)))
    }

    /// Remove `set_id`'s chunk rows and held references inside `txn`.
    pub(super) fn delete_chunks_for_set(
        txn: &redb::WriteTransaction,
        set_id: SetId,
    ) -> Result<(), StoreError> {
        shared::preserve_all(txn, set_id)?;
        shared::release_all(txn, set_id)?;
        {
            let id_key = set_id_key(set_id);
            let mut header = txn.open_table(SETS_HEADER)?;
            header.remove(id_key.as_slice())?;
            let mut manifest = txn.open_table(SETS_MANIFEST)?;
            manifest.remove(id_key.as_slice())?;
            for table_def in [PAIR_BLOBS, IMAGE_BLOBS, THUMB_BLOBS] {
                let mut table = txn.open_table(table_def)?;
                let keys = collect_prefix_keys(&table, set_id)?;
                for k in keys {
                    table.remove(k.as_slice())?;
                }
            }
        }
        Ok(())
    }
}

/// Every blob `manifest` points at in another set.
fn shared_refs(manifest: &ManifestV1) -> HashSet<SharedRef> {
    let mut refs = HashSet::new();
    for entry in &manifest.pairs {
        if let Some(origin) = manifest.sealed_in.get(&entry.pair_id.as_uuid()) {
            refs.insert(SharedRef {
                kind: Kind::Pair,
                origin: *origin,
                id: entry.pair_id.as_uuid(),
                generation: entry.generation,
            });
        }
        for image_id in &entry.image_ids {
            if let Some(origin) = manifest.sealed_in.get(&image_id.as_uuid()) {
                refs.insert(SharedRef {
                    kind: Kind::Image,
                    origin: *origin,
                    id: image_id.as_uuid(),
                    generation: 0,
                });
            }
        }
    }
    refs
}

fn seal_extracted(
    user_id: &str,
    set_id: SetId,
    img: &ExtractedImage,
    key: &EncryptionKey,
    images: &mut Vec<(ImageId, Vec<u8>)>,
    thumbs: &mut Vec<(ImageId, Vec<u8>)>,
) -> Result<(), StoreError> {
    let image = ImagePayloadV1 {
        mime: img.mime.clone(),
        bytes: img.bytes.clone(),
    };
    let thumb = ThumbPayloadV1 {
        mime: img.thumb_mime.clone(),
        bytes: img.thumb_bytes.clone(),
    };
    images.push((
        img.image_id,
        crypto::seal_image_v1(user_id, set_id, img.image_id, &image, key)?,
    ));
    thumbs.push((
        img.image_id,
        crypto::seal_thumb_v1(user_id, set_id, img.image_id, &thumb, key)?,
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "alice";

    fn key() -> EncryptionKey {
        EncryptionKey::from_header_value("Y2h1bmstd2luZG93LXRlc3Qta2V5LW1hdGVyaWFsLTA=").unwrap()
    }

    fn pairs(count: usize) -> Vec<(String, String)> {
        (0..count).map(|i| (format!("user {i}"), format!("assistant {i}"))).collect()
    }

    /// A whole-blob (format 1) set holding `history`, with its own memory and prompt.
    fn whole_set(store: &RedbHistoryStore, history: &[(String, String)], key: &EncryptionKey) -> SetId {
        let set_id = SetId::new();
        store.create_set(USER, set_id, "Window chat", "be brief", false, key).unwrap();
        let mut snap = store.load_snapshot(USER, set_id, key).unwrap();
        snap.memory = "likes tea".into();
        snap.history = history.to_vec();
        store.commit_snapshot(USER, snap.version, snap, key).unwrap();
        assert!(!store.load_meta(USER, set_id).unwrap().blob_format.is_chunked());
        set_id
    }

    fn chunked_set(store: &RedbHistoryStore, history: &[(String, String)], key: &EncryptionKey) -> SetId {
        let set_id = whole_set(store, history, key);
        assert!(store.migrate_set_to_chunks(USER, set_id, key).unwrap());
        set_id
    }

    #[test]
    fn migration_keeps_pair_order_content_header_and_version() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let history = pairs(5);
        let set_id = whole_set(&store, &history, &key);
        let before = store.load_snapshot(USER, set_id, &key).unwrap();

        assert!(store.migrate_set_to_chunks(USER, set_id, &key).unwrap());
        let meta = store.load_meta(USER, set_id).unwrap();
        assert!(meta.blob_format.is_chunked());
        assert_eq!(meta.version, before.version, "migration is not a content change");
        assert_eq!(meta.pair_count, Some(5));

        let after = store.load_logical(USER, set_id, &key).unwrap().into_snapshot();
        assert_eq!(after.history, history);
        assert_eq!(after.pair_ids.len(), 5);
        assert_eq!(after.display_name, "Window chat");
        assert_eq!(after.memory, "likes tea");
        assert_eq!(after.system_prompt, "be brief");
        assert_eq!(after.is_default, before.is_default);
        assert_eq!(after.privacy_level, before.privacy_level);

        assert!(!store.migrate_set_to_chunks(USER, set_id, &key).unwrap(), "second migration is a no-op");
        let again = store.load_logical(USER, set_id, &key).unwrap().into_snapshot();
        assert_eq!(again.history, history);
        assert_eq!(again.pair_ids, after.pair_ids);
    }

    #[test]
    fn migrated_set_accepts_appends_after_the_last_pair() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let set_id = chunked_set(&store, &pairs(2), &key);
        let snap = store.load_snapshot(USER, set_id, &key).unwrap();
        let next = crate::history::ops::append_pair(&snap, "user 2", "assistant 2").unwrap();
        store.commit_snapshot(USER, snap.version, next, &key).unwrap();
        assert_eq!(store.load_logical(USER, set_id, &key).unwrap().into_snapshot().history, pairs(3));
    }

    #[test]
    fn empty_history_migrates_and_pages_to_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let set_id = chunked_set(&store, &[], &key);
        let page = store.load_page(USER, set_id, &key, Some(10), None, true).unwrap();
        assert!(page.history.is_empty());
        assert_eq!((page.history_start, page.history_total, page.has_more), (0, 0, false));
        assert_eq!(page.memory, "likes tea");
        assert!(matches!(store.load_pair(USER, set_id, 0, &key), Err(StoreError::InvalidInput)));
    }

    /// Chunked windows must page exactly like the whole-blob format: same
    /// pairs, start, total and `has_more` at every boundary.
    #[test]
    fn chunked_pages_match_whole_blob_pages_at_window_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let total = 7;
        let history = pairs(total);
        let whole = whole_set(&store, &history, &key);
        let chunked = chunked_set(&store, &history, &key);

        let limits = [None, Some(0), Some(1), Some(3), Some(total - 1), Some(total), Some(total + 1)];
        let befores = [None, Some(0), Some(1), Some(2), Some(3), Some(4), Some(total - 1), Some(total), Some(total + 1), Some(usize::MAX)];
        for limit in limits {
            for before in befores {
                for thumbnails in [false, true] {
                    let expected = store.load_page(USER, whole, &key, limit, before, thumbnails).unwrap();
                    let page = store.load_page(USER, chunked, &key, limit, before, thumbnails).unwrap();
                    let case = format!("limit={limit:?} before={before:?}");
                    assert_eq!(page.history, expected.history, "{case}");
                    assert_eq!(page.history_start, expected.history_start, "{case}");
                    assert_eq!(page.history_total, total, "{case}");
                    assert_eq!(page.has_more, expected.has_more, "{case}");
                    assert_eq!(page.memory, "likes tea", "{case}");
                }
            }
        }

        let tail = store.load_page(USER, chunked, &key, Some(3), None, true).unwrap();
        assert_eq!(tail.history, history[4..].to_vec());
        assert_eq!((tail.history_start, tail.has_more), (4, true));
        let one_window = store.load_page(USER, chunked, &key, Some(3), Some(3), true).unwrap();
        assert_eq!(one_window.history, history[..3].to_vec());
        assert!(!one_window.has_more, "a window ending at the first pair has nothing older");
        let partial = store.load_page(USER, chunked, &key, Some(3), Some(1), true).unwrap();
        assert_eq!(partial.history, history[..1].to_vec());
        assert!(!partial.has_more);
        let past_start = store.load_page(USER, chunked, &key, Some(3), Some(0), true).unwrap();
        assert!(past_start.history.is_empty());
        assert_eq!((past_start.history_start, past_start.has_more), (0, false));
    }

    #[test]
    fn single_pair_reads_hit_every_index_and_reject_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let history = pairs(4);
        let set_id = chunked_set(&store, &history, &key);
        for (index, pair) in history.iter().enumerate() {
            assert_eq!(&store.load_pair(USER, set_id, index, &key).unwrap().1, pair);
        }
        for index in [history.len(), history.len() + 1, usize::MAX] {
            assert!(
                matches!(store.load_pair(USER, set_id, index, &key), Err(StoreError::InvalidInput)),
                "index {index}"
            );
        }
    }

    /// Tables still holding a row keyed by `set_id` (as the set itself or as a
    /// reference holder).
    fn set_rows(store: &RedbHistoryStore, set_id: SetId) -> Vec<&'static str> {
        let txn = store.db.begin_read().unwrap();
        let id = set_id_key(set_id);
        let mut found = Vec::new();
        for (name, def) in [
            ("sets_meta", SETS_META),
            ("sets_blob", SETS_BLOB),
            ("sets_name", SETS_NAME),
            ("sets_policy", SETS_POLICY),
            ("sets_header", SETS_HEADER),
            ("sets_manifest", SETS_MANIFEST),
        ] {
            let table = txn.open_table(def).unwrap();
            let present = table.get(id.as_slice()).unwrap().is_some();
            if present {
                found.push(name);
            }
        }
        for (name, def) in [
            ("pair_blobs", PAIR_BLOBS),
            ("image_blobs", IMAGE_BLOBS),
            ("thumb_blobs", THUMB_BLOBS),
        ] {
            let table = txn.open_table(def).unwrap();
            if !collect_prefix_keys(&table, set_id).unwrap().is_empty() {
                found.push(name);
            }
        }
        let held = txn.open_table(super::super::tables::HELD_REFS).unwrap();
        let holds = held
            .iter()
            .unwrap()
            .any(|entry| entry.unwrap().0.value().starts_with(set_id.as_bytes()));
        if holds {
            found.push("held_refs");
        }
        found
    }

    /// Reference-count and preserved rows for blobs whose origin is `set_id`.
    fn shared_rows(store: &RedbHistoryStore, set_id: SetId) -> Vec<&'static str> {
        let txn = store.db.begin_read().unwrap();
        let mut found = Vec::new();
        let refs = txn.open_table(super::super::tables::BLOB_REFS).unwrap();
        let counted = refs
            .iter()
            .unwrap()
            .any(|entry| &entry.unwrap().0.value()[1..17] == set_id.as_bytes());
        if counted {
            found.push("blob_refs");
        }
        let preserved = txn.open_table(PRESERVED_BLOBS).unwrap();
        let kept = preserved
            .iter()
            .unwrap()
            .any(|entry| &entry.unwrap().0.value()[1..17] == set_id.as_bytes());
        if kept {
            found.push("preserved_blobs");
        }
        found
    }

    fn fork(store: &RedbHistoryStore, source: SetId, pair_count: usize, key: &EncryptionKey) -> SetId {
        let fork_id = SetId::new();
        let version = store.load_meta(USER, source).unwrap().version;
        let spec = ForkSpec {
            set_id: fork_id,
            version: SetVersion(1),
            display_name: "fork",
            privacy_level: PrivacyLevel::default_chat(),
        };
        store
            .create_chunked_fork(USER, source, version, pair_count, &spec, key, None)
            .unwrap();
        fork_id
    }

    /// A privacy change prepared against the whole blob must not commit once
    /// the set migrated to chunks: its manifest would stay sealed for the old
    /// version and the set would never decrypt again.
    #[test]
    fn audit_store_policy_change_racing_chunk_migration_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let history = pairs(3);
        let set_id = whole_set(&store, &history, &key);
        let version = store.load_meta(USER, set_id).unwrap().version;

        let change = store
            .prepare_policy_change(USER, set_id, version, PrivacyLevel::NonPrivate, &key)
            .unwrap()
            .expect("policy differs");
        assert!(store.migrate_set_to_chunks(USER, set_id, &key).unwrap());
        let result = store.commit_policy_change(USER, set_id, version, change);
        assert!(
            matches!(result, Err(StoreError::Conflict { current }) if current == version),
            "stale-format policy change must conflict, got {result:?}"
        );

        let meta = store.load_meta(USER, set_id).unwrap();
        assert!(meta.blob_format.is_chunked());
        assert_eq!(meta.version, version);
        assert!(!set_rows(&store, set_id).contains(&"sets_blob"));
        let snap = store.load_snapshot(USER, set_id, &key).unwrap();
        assert_eq!(snap.history, history);
        assert_eq!(snap.privacy_level, PrivacyLevel::default_chat());

        let next = store
            .change_policy(USER, set_id, version, PrivacyLevel::NonPrivate, &key)
            .unwrap();
        let snap = store.load_snapshot(USER, set_id, &key).unwrap();
        assert_eq!(snap.version, next);
        assert_eq!(snap.history, history);
        assert_eq!(snap.privacy_level, PrivacyLevel::NonPrivate);
    }

    /// Every chunked read sees one committed state: a reader racing a writer
    /// that rewrites every pair never mixes versions or fails to decrypt.
    #[test]
    fn audit_store_chunked_reads_see_one_commit_under_concurrent_writes() {
        use std::sync::atomic::{AtomicBool, Ordering};

        const COMMITS: usize = 150;
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let content = |tag: &str| -> Vec<(String, String)> {
            (0..4)
                .map(|i| (format!("{tag} user {i}"), format!("{tag} assistant {i}")))
                .collect()
        };
        let (a, b) = (content("A"), content("B"));
        let set_id = chunked_set(&store, &a, &key);
        let done = AtomicBool::new(false);

        let (loads, failures) = std::thread::scope(|s| {
            s.spawn(|| {
                let mut snap = store.load_snapshot(USER, set_id, &key).unwrap();
                for round in 0..COMMITS {
                    snap.history = if round % 2 == 0 { b.clone() } else { a.clone() };
                    let (version, _) = store
                        .commit_snapshot(USER, snap.version, snap.clone(), &key)
                        .unwrap();
                    snap.version = version;
                }
                done.store(true, Ordering::Release);
            });
            let mut loads = 0usize;
            let mut failures = Vec::new();
            while !done.load(Ordering::Acquire) && failures.len() < 5 {
                match store.load_logical(USER, set_id, &key) {
                    Ok(logical) => {
                        let history = logical.into_snapshot().history;
                        if history != a && history != b {
                            failures.push(format!("load_logical mixed: {history:?}"));
                        }
                    }
                    Err(err) => failures.push(format!("load_logical: {err:?}")),
                }
                match store.load_page(USER, set_id, &key, Some(2), None, false) {
                    Ok(page) => {
                        if page.history != a[2..] && page.history != b[2..] {
                            failures.push(format!("load_page mixed: {:?}", page.history));
                        }
                    }
                    Err(err) => failures.push(format!("load_page: {err:?}")),
                }
                match store.load_pair(USER, set_id, 3, &key) {
                    Ok((_, pair)) => {
                        if pair != a[3] && pair != b[3] {
                            failures.push(format!("load_pair mixed: {pair:?}"));
                        }
                    }
                    Err(err) => failures.push(format!("load_pair: {err:?}")),
                }
                loads += 1;
            }
            (loads, failures)
        });
        assert!(loads > 0, "reader never ran");
        assert!(failures.is_empty(), "after {loads} load rounds: {failures:#?}");
    }

    /// Chunk cleanup is part of the delete: when it fails, nothing is deleted.
    #[test]
    fn audit_store_failed_chunk_cleanup_keeps_the_set() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let history = pairs(2);
        let set_id = chunked_set(&store, &history, &key);
        let version = store.load_meta(USER, set_id).unwrap().version;

        let txn = store.db.begin_write().unwrap();
        {
            let mut held = txn.open_table(super::super::tables::HELD_REFS).unwrap();
            let mut corrupt = set_id.as_bytes().to_vec();
            corrupt.push(1);
            held.insert(corrupt.as_slice(), ()).unwrap();
        }
        txn.commit().unwrap();

        assert!(store.delete_set(USER, set_id, version).is_err());
        assert_eq!(store.load_snapshot(USER, set_id, &key).unwrap().history, history);
        assert!(store.list_set_ids(USER).unwrap().iter().any(|(id, _)| *id == set_id));
    }

    #[test]
    fn audit_store_delete_removes_every_chunk_row_of_source_and_fork() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let history = pairs(3);

        let source = chunked_set(&store, &history, &key);
        let forked = fork(&store, source, 2, &key);
        let version = store.load_meta(USER, source).unwrap().version;
        store.delete_set(USER, source, version).unwrap();
        assert_eq!(set_rows(&store, source), Vec::<&str>::new());
        assert_eq!(store.load_snapshot(USER, forked, &key).unwrap().history, history[..2].to_vec());
        store.delete_set(USER, forked, SetVersion(1)).unwrap();
        assert_eq!(set_rows(&store, forked), Vec::<&str>::new());
        assert_eq!(shared_rows(&store, source), Vec::<&str>::new());

        let source = chunked_set(&store, &history, &key);
        let forked = fork(&store, source, 2, &key);
        store.delete_set(USER, forked, SetVersion(1)).unwrap();
        assert_eq!(set_rows(&store, forked), Vec::<&str>::new());
        assert_eq!(shared_rows(&store, source), Vec::<&str>::new());
        assert_eq!(store.load_snapshot(USER, source, &key).unwrap().history, history);
    }

    fn png_data_url() -> String {
        use base64::Engine;
        let img: image::ImageBuffer<image::Rgb<u8>, Vec<u8>> =
            image::ImageBuffer::from_fn(4, 4, |x, y| image::Rgb([(x * 40) as u8, (y * 40) as u8, 120]));
        let mut png = Vec::new();
        image::write_buffer_with_format(
            &mut std::io::Cursor::new(&mut png),
            img.as_raw(),
            4,
            4,
            image::ExtendedColorType::Rgb8,
            image::ImageFormat::Png,
        )
        .unwrap();
        format!("data:image/png;base64,{}", base64::engine::general_purpose::STANDARD.encode(&png))
    }

    /// Four pairs tagged `tag`; with `image`, every user message carries one.
    fn tagged(tag: &str, image: bool) -> Vec<(String, String)> {
        let url = png_data_url();
        (0..4)
            .map(|i| {
                let user = if image {
                    format!("{tag} user {i}\n[IMAGE:{url}]")
                } else {
                    format!("{tag} user {i}")
                };
                (user, format!("{tag} assistant {i}"))
            })
            .collect()
    }

    /// The single tag every pair of `history` (starting at pair `offset`)
    /// belongs to. Pairs tagged `A` must carry a resolvable image.
    fn one_tag(history: &[(String, String)], offset: usize) -> Result<String, String> {
        let mut seen = None;
        for (i, (user, assistant)) in history.iter().enumerate() {
            let tag = assistant
                .strip_suffix(&format!(" assistant {}", offset + i))
                .ok_or_else(|| format!("pair {i}: {assistant:?}"))?;
            if !user.starts_with(&format!("{tag} user {}", offset + i)) {
                return Err(format!("pair {i} user {user:.40?} vs assistant {assistant:?}"));
            }
            if user.contains("[IMAGE:unavailable]") || (tag == "A" && !user.contains("[IMAGE:")) {
                return Err(format!("pair {i} image: {user:.60?}"));
            }
            if *seen.get_or_insert(tag) != tag {
                return Err(format!("mixed tags in {history:.200?}"));
            }
        }
        Ok(seen.unwrap_or_default().to_owned())
    }

    /// Whole-blob reads race whole-blob commits, a chunk migration and
    /// chunked commits that drop and re-add images: every load is one
    /// committed content with its images, never an error.
    #[test]
    fn audit_r2_store_whole_blob_reads_see_one_commit_across_migration() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        const SETS: usize = 5;
        const COMMITS: usize = 12;
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let (a, b) = (tagged("A", true), tagged("B", false));
        let sets: Vec<SetId> = (0..SETS).map(|_| whole_set(&store, &a, &key)).collect();
        let current = AtomicUsize::new(0);
        let done = AtomicBool::new(false);

        let (loads, failures) = std::thread::scope(|s| {
            s.spawn(|| {
                for (index, set_id) in sets.iter().enumerate() {
                    current.store(index, Ordering::Release);
                    let mut snap = store.load_snapshot(USER, *set_id, &key).unwrap();
                    for round in 0..2 * COMMITS {
                        if round == COMMITS {
                            assert!(store.migrate_set_to_chunks(USER, *set_id, &key).unwrap());
                            snap = store.load_snapshot(USER, *set_id, &key).unwrap();
                        }
                        snap.history = if round % 2 == 0 { b.clone() } else { a.clone() };
                        let (version, _) = store
                            .commit_snapshot(USER, snap.version, snap.clone(), &key)
                            .unwrap();
                        snap.version = version;
                    }
                }
                done.store(true, Ordering::Release);
            });
            let mut loads = 0usize;
            let mut failures = Vec::new();
            while !done.load(Ordering::Acquire) && failures.len() < 5 {
                let set_id = sets[current.load(Ordering::Acquire)];
                match store.load_snapshot(USER, set_id, &key) {
                    Ok(snap) => {
                        if let Err(err) = one_tag(&snap.history, 0) {
                            failures.push(format!("load_snapshot: {err}"));
                        }
                    }
                    Err(err) => failures.push(format!("load_snapshot: {err:?}")),
                }
                match store.load_logical(USER, set_id, &key) {
                    Ok(logical) => {
                        if let Err(err) = one_tag(&logical.into_snapshot().history, 0) {
                            failures.push(format!("load_logical: {err}"));
                        }
                    }
                    Err(err) => failures.push(format!("load_logical: {err:?}")),
                }
                match store.load_page(USER, set_id, &key, Some(2), None, false) {
                    Ok(page) => {
                        if let Err(err) = one_tag(&page.history, 2) {
                            failures.push(format!("load_page: {err}"));
                        }
                    }
                    Err(err) => failures.push(format!("load_page: {err:?}")),
                }
                match store.load_pair(USER, set_id, 3, &key) {
                    Ok((_, pair)) => {
                        if let Err(err) = one_tag(std::slice::from_ref(&pair), 3) {
                            failures.push(format!("load_pair: {err}"));
                        }
                    }
                    Err(err) => failures.push(format!("load_pair: {err:?}")),
                }
                loads += 1;
            }
            (loads, failures)
        });
        assert!(loads > 0, "reader never ran");
        assert!(failures.is_empty(), "after {loads} load rounds: {failures:#?}");
    }

    /// Commit `content` from the version last observed, adopting the current
    /// version on conflict. Any other error is recorded as a failure.
    fn commit_racing(
        store: &RedbHistoryStore,
        set_id: SetId,
        content: &[(String, String)],
        key: &EncryptionKey,
        rounds: usize,
    ) -> (usize, Vec<String>) {
        let mut snap = store.load_snapshot(USER, set_id, key).unwrap();
        let mut conflicts = 0;
        let mut failures = Vec::new();
        for _ in 0..rounds {
            snap.history = content.to_vec();
            match store.commit_snapshot(USER, snap.version, snap.clone(), key) {
                Ok((version, _)) => snap.version = version,
                Err(StoreError::Conflict { current }) => {
                    conflicts += 1;
                    snap.version = current;
                }
                Err(err) => failures.push(format!("commit: {err:?}")),
            }
        }
        (conflicts, failures)
    }

    /// Two writers committing a chunked set from the version each last saw:
    /// a lost race is always `Conflict`, and the set ends as one of the writes.
    #[test]
    fn audit_r2_store_racing_chunked_commits_only_conflict() {
        const ROUNDS: usize = 40;
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let (a, b) = (tagged("A", true), tagged("B", false));
        let set_id = chunked_set(&store, &tagged("C", false), &key);

        let results = std::thread::scope(|s| {
            let ta = s.spawn(|| commit_racing(&store, set_id, &a, &key, ROUNDS));
            let tb = s.spawn(|| commit_racing(&store, set_id, &b, &key, ROUNDS));
            [ta.join().unwrap(), tb.join().unwrap()]
        });
        let conflicts: Vec<usize> = results.iter().map(|(c, _)| *c).collect();
        let failures: Vec<&String> = results.iter().flat_map(|(_, f)| f).collect();
        assert!(failures.is_empty(), "conflicts {conflicts:?}: {failures:#?}");
        let history = store.load_snapshot(USER, set_id, &key).unwrap().history;
        let tag = one_tag(&history, 0).unwrap();
        assert!(tag == "A" || tag == "B", "final content {tag}");
    }

    /// Privacy changes racing content commits, on whole-blob and chunked sets:
    /// every outcome is Ok or `Conflict`.
    #[test]
    fn audit_r2_store_policy_change_racing_commits_only_conflicts() {
        const ROUNDS: usize = 30;
        let dir = tempfile::tempdir().unwrap();
        let store = RedbHistoryStore::open(dir.path().join("history.redb")).unwrap();
        let key = key();
        let (a, b) = (tagged("A", true), tagged("B", false));
        for set_id in [whole_set(&store, &a, &key), chunked_set(&store, &a, &key)] {
            let (writer, policy) = std::thread::scope(|s| {
                let writer = s.spawn(|| {
                    let (_, mut failures) = commit_racing(&store, set_id, &b, &key, ROUNDS / 2);
                    failures.extend(commit_racing(&store, set_id, &a, &key, ROUNDS / 2).1);
                    failures
                });
                let policy = s.spawn(|| {
                    let mut version = store.load_meta(USER, set_id).unwrap().version;
                    let mut failures = Vec::new();
                    for round in 0..ROUNDS {
                        let level = if round % 2 == 0 {
                            PrivacyLevel::NonPrivate
                        } else {
                            PrivacyLevel::Private
                        };
                        match store.change_policy(USER, set_id, version, level, &key) {
                            Ok(next) => version = next,
                            Err(StoreError::Conflict { current }) => version = current,
                            Err(err) => failures.push(format!("change_policy: {err:?}")),
                        }
                    }
                    failures
                });
                (writer.join().unwrap(), policy.join().unwrap())
            });
            assert!(writer.is_empty() && policy.is_empty(), "writer {writer:#?} policy {policy:#?}");
            let history = store.load_snapshot(USER, set_id, &key).unwrap().history;
            let tag = one_tag(&history, 0).unwrap();
            assert!(tag == "A" || tag == "B", "final content {tag}");
        }
    }
}
