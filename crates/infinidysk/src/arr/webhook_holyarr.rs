//! HolyArrs' webhook side: alert deliveries on their own route, proved by the
//! instance's API key signing each one, and their conversion into the events the
//! webhook worker applies.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use infinidysk_arr::webhook::{File, Media};
use infinidysk_arr::{self as arr, Arr};
use infinidysk_core::JobId;
use infinidysk_db::Db;
use uuid::Uuid;

use super::{Discovery, webhook::Failure};

/// How many recent HolyArrs imports one conversion reads. The endpoint gives the
/// newest `limit` imports and pages by nothing, and `limit` caps at 500 (above it
/// the endpoint falls back to its default of 20), so the widest window is the
/// burst cover.
const IMPORTS_READ: i64 = 500;
/// Config key of the per-instance HolyArrs import cursors.
const IMPORT_CURSORS: &str = "holyarr_import_cursors";

/// Stores a HolyArrs alert delivery for the worker; answers once it is durable. Its
/// signature — not Basic auth — proves the sender: HolyArrs signs each delivery with
/// the instance's API key, which is the alert's secret.
pub(super) async fn receive_holyarr(
    State(discovery): State<Arc<Discovery>>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let secret = discovery
        .config
        .read()
        .await
        .settings()
        .arr_instances
        .iter()
        .find(|a| a.id == id && a.enabled && a.profile == crate::config::ArrProfile::HolyArr)
        .map(|a| a.api_key.0.clone());
    let Some(secret) = secret else {
        return StatusCode::NOT_FOUND;
    };
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or_default(|d| d.as_secs()),
    )
    .unwrap_or_default();
    if let Err(reason) = arr::holyarr::verify_signature(
        &secret,
        &header("x-holyarrs-timestamp"),
        &header("x-holyarrs-delivery"),
        &header("x-holyarrs-signature"),
        &body,
        now,
    ) {
        tracing::warn!(reason, "refused a HolyArrs webhook delivery");
        return StatusCode::UNAUTHORIZED;
    }
    let alert: arr::holyarr::Alert = match serde_json::from_slice(&body) {
        Ok(alert) => alert,
        Err(error) => {
            tracing::debug!(reason = %error, "a HolyArrs delivery did not parse");
            return StatusCode::BAD_REQUEST;
        }
    };
    if alert.test || !arr::holyarr::MOMENTS.contains(&alert.moment.as_str()) {
        // A moment we do not act on: acknowledged, stored for nothing.
        return StatusCode::OK;
    }
    let db = discovery.queue.db();
    let _writing = db.write_permit().await;
    match db.push_arr_event(id, &body).await {
        Ok(()) => {
            discovery.wake.notify_one();
            StatusCode::OK
        }
        Err(error) => {
            tracing::warn!(reason = %error, "storing a HolyArrs webhook delivery failed");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

impl Discovery {
    /// HolyArrs alert deliveries: an import converts through its imports API (the
    /// payload's own paths are truncated by HolyArrs), a deletion or a rename kicks
    /// off a reconciliation that acts on it at once.
    pub(super) async fn apply_holyarr(
        &self,
        db: &Db,
        arr: &Arr,
        body: &[u8],
    ) -> Result<(), Failure> {
        let alert: arr::holyarr::Alert =
            serde_json::from_slice(body).map_err(|e| Failure::Drop(e.to_string()))?;
        match alert.moment.as_str() {
            "import" => self.holyarr_imports(db, arr).await,
            "delete" | "rename" => {
                self.request_reconcile(arr.id);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Converts HolyArrs' recent imports into adoptions: every placed file of an
    /// import whose download was ours is adopted as if the Arr had sent the import
    /// Servarr-style. A single-file import also records the media it placed (its
    /// slots), so a waiting replacement attempt links at adoption; multi-file imports
    /// carry no media — the same single-file rule as Servarr, applied by `adopt`.
    /// A per-instance cursor keeps the conversion from repeating; it only moves when
    /// the read proves nothing unconverted hides below the window
    /// ([`arr::holyarr::window_complete`]).
    async fn holyarr_imports(&self, db: &Db, arr: &Arr) -> Result<(), Failure> {
        let imports = arr::holyarr::imports(&self.http, arr, IMPORTS_READ).await?;
        let cursor = self.holyarr_cursor(db, arr.id).await?;
        let mut last = cursor;
        let mut adopted = 0;
        let mut externals: BTreeMap<i64, Option<String>> = BTreeMap::new();
        for import in imports
            .iter()
            .filter(|i| i.id > cursor && arr::holyarr::settled(i))
        {
            last = last.max(import.id);
            let Some(download_id) = import.download_id else {
                continue;
            };
            let external = if let Some(external) = externals.get(&download_id) {
                external.clone()
            } else {
                let external =
                    arr::holyarr::download_external_id(&self.http, arr, download_id).await?;
                externals.insert(download_id, external.clone());
                external
            };
            // The external id is the nzobid we gave HolyArrs: one of our job ids. A
            // client that kept something else (a torrent hash) is not ours to adopt.
            let Some(job) = external
                .as_deref()
                .and_then(|id| Uuid::parse_str(id).ok().map(JobId))
            else {
                continue;
            };
            let files: Vec<File> = arr::holyarr::placed_steps(import)
                .iter()
                .map(|step| File {
                    // HolyArrs' file ids mean nothing to us until reconciliation walks
                    // its library; ownership keys on the library path until then.
                    id: None,
                    path: step.target_path.clone(),
                    source: Some(step.source_file.clone()),
                })
                .collect();
            if files.is_empty() {
                continue;
            }
            // What a Servarr `Imported` delivery triggers for this import: the
            // adoption is the whole event. HolyArrs names no replaced file — an
            // upgrade's old file keeps its id until reconciliation fills ids, and
            // the daily reconciliation retires what its library no longer has. A
            // single-file import carries the media it placed (its slots) so a
            // waiting replacement attempt links here; adopt's single-file rule
            // drops it for multi-file imports, as for Servarr.
            let media = arr::holyarr::import_media(import).map(|(kind, ids)| Media { kind, ids });
            self.adopt(db, arr, job, files, media.as_ref()).await?;
            adopted += 1;
        }
        // A full window reaching above the cursor may hide older unconverted
        // imports below it — the endpoint pages by nothing — so the cursor stays
        // where it is and the next run re-reads the same window (adoption is an
        // upsert); daily reconciliation is the backstop for what the window hides.
        if last > cursor && arr::holyarr::window_complete(cursor, IMPORTS_READ, &imports) {
            self.write_holyarr_cursor(db, arr.id, last).await?;
            if adopted > 0 {
                tracing::info!(arr = %arr.name, adopted, "adopted HolyArrs imports");
            }
        }
        Ok(())
    }

    /// The last HolyArrs import id this instance has converted.
    async fn holyarr_cursor(&self, db: &Db, instance: Uuid) -> Result<i64, Failure> {
        Ok(self
            .holyarr_cursors(db)
            .await?
            .get(&instance.to_string())
            .copied()
            .unwrap_or_default())
    }

    async fn holyarr_cursors(&self, db: &Db) -> Result<BTreeMap<String, i64>, Failure> {
        Ok(db
            .config()
            .await?
            .into_iter()
            .find(|(key, _)| key == IMPORT_CURSORS)
            .and_then(|(_, value)| serde_json::from_str(&value).ok())
            .unwrap_or_default())
    }

    async fn write_holyarr_cursor(
        &self,
        db: &Db,
        instance: Uuid,
        last: i64,
    ) -> Result<(), Failure> {
        let mut cursors = self.holyarr_cursors(db).await?;
        cursors.insert(instance.to_string(), last);
        let value = serde_json::to_string(&cursors).map_err(|e| Failure::Drop(e.to_string()))?;
        db.write_config(&[(IMPORT_CURSORS, &value)], &[]).await?;
        Ok(())
    }
}
