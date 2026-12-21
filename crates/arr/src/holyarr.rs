//! HolyArrs' native `/api/v1` surface: the alert-webhook authentication and payload we
//! accept, the import records its webhooks point us at, and the SAB download clients it
//! holds. HolyArrs is one app for shows, movies and music, so one instance covers all
//! three; everything else about the integration follows the Arr patterns.
//!
//! HolyArrs truncates every absolute path in a webhook payload to its last name, so the
//! import conversion resolves real paths from the imports API instead of trusting the
//! payload. The payload still tells us *when* to look and which moments to act on.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use reqwest::Client;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::inventory::LibraryFile;
use crate::repair::{Media, MediaFile, RepairTarget};
use crate::{Arr, Error, Method, Owner, Plan, SabClient, Session, Underway, fetch, send};
use infinidysk_core::media::Kind;

/// How old a signed delivery may be before we refuse it. HolyArrs signs with unix
/// seconds; receivers are asked to refuse old timestamps.
const MAX_SKEW_SECS: i64 = 300;

/// The moments we ask HolyArrs to send: imports to adopt, and the deletions and renames
/// that a reconciliation (kicked off at once) then has to act on.
pub const MOMENTS: [&str; 3] = ["import", "delete", "rename"];

/// Verifies an alert delivery's `X-HolyArrs-Signature`: `sha256=` plus the hex
/// HMAC-SHA256 of `<timestamp>.<delivery>.<body>`, keyed with the alert's secret.
/// `now` is seconds since the epoch, passed in so tests can freeze it.
pub fn verify_signature(
    secret: &str,
    timestamp: &str,
    delivery: &str,
    signature: &str,
    body: &[u8],
    now: i64,
) -> Result<(), String> {
    let ts: i64 = timestamp
        .parse()
        .map_err(|_| "a malformed timestamp header".to_owned())?;
    // Saturating, so a huge parsed timestamp cannot panic; both directions count.
    if ts <= 0 || now.saturating_sub(ts) > MAX_SKEW_SECS || ts.saturating_sub(now) > MAX_SKEW_SECS {
        return Err("a timestamp outside the acceptance window".to_owned());
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map_err(|e| format!("the secret cannot key an HMAC: {e}"))?;
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(delivery.as_bytes());
    mac.update(b".");
    mac.update(body);
    let want = hex(&mac.finalize().into_bytes());
    let Some(got) = signature.strip_prefix("sha256=") else {
        return Err("a signature without the sha256= prefix".to_owned());
    };
    if !slow_eq(want.as_bytes(), got.as_bytes()) {
        return Err("a signature that does not match the body".to_owned());
    }
    Ok(())
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Timing must not leak the signature, so compare without short-circuiting.
fn slow_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// What an alert webhook posts. The show/movie/artist blocks and `data` carry paths
/// HolyArrs truncates; the moments we act on are resolved from the imports API.
#[derive(Debug, Deserialize)]
pub struct Alert {
    pub moment: String,
    #[serde(default)]
    pub event_kind: Option<String>,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub test: bool,
    #[serde(default)]
    pub movie: Option<Named>,
    #[serde(default)]
    pub show: Option<Named>,
    #[serde(default)]
    pub artist: Option<Named>,
}

#[derive(Debug, Deserialize)]
pub struct Named {
    pub id: i64,
    #[serde(default)]
    pub name: String,
}

/// HolyArrs writes `null` for a list an import never produced: a failed import has no
/// plan. `#[serde(default)]` covers only an absent field, so a present `null` would fail
/// the whole page and discard every import beside it. Read it as empty.
fn null_is_empty<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// One import as HolyArrs records it. Top-level keys are the untagged Go field names
/// (`PascalCase`, with `ID` and `DownloadID` irregular); plan and result entries carry
/// their `snake_case` tags.
#[derive(Debug, Deserialize)]
pub struct Import {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "DownloadID", default)]
    pub download_id: Option<i64>,
    #[serde(rename = "FromPath", default)]
    pub from_path: String,
    #[serde(rename = "Kind", default)]
    pub kind: String,
    /// `pending`, `placing`, `done`, `partly_done`, `failed`, `rejected`.
    #[serde(rename = "State", default)]
    pub state: String,
    #[serde(rename = "Plan", default, deserialize_with = "null_is_empty")]
    pub plan: Vec<PlanStep>,
    #[serde(rename = "Result", default, deserialize_with = "null_is_empty")]
    pub result: Vec<PlaceResult>,
}

/// One file of an import plan.
#[derive(Debug, Deserialize)]
pub struct PlanStep {
    #[serde(default)]
    pub source_file: String,
    #[serde(default)]
    pub target_path: String,
    /// hardlink, move or copy place a file; refuse and skip leave it.
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub replaces_file_id: Option<i64>,
    /// The slots the step filled in the import's plan (live JSON:
    /// `"target_slot_ids": [31304]`).
    #[serde(default, deserialize_with = "null_is_empty")]
    pub target_slot_ids: Vec<i64>,
}

/// How placing one planned file ended.
#[derive(Debug, Deserialize)]
pub struct PlaceResult {
    #[serde(default)]
    pub source_file: String,
    #[serde(default)]
    pub outcome: String,
}

#[derive(Debug, Deserialize)]
struct ImportsPage {
    #[serde(default)]
    imports: Vec<Import>,
}

/// The plan steps that placed a file into the library: a placing method, a target
/// path, and either no result entry (older records) or one that says `placed`.
pub fn placed_steps(import: &Import) -> Vec<&PlanStep> {
    import
        .plan
        .iter()
        .filter(|step| {
            matches!(step.method.as_str(), "hardlink" | "move" | "copy")
                && !step.target_path.is_empty()
                && import
                    .result
                    .iter()
                    .find(|r| r.source_file == step.source_file)
                    .is_none_or(|r| r.outcome == "placed")
        })
        .collect()
}

/// The media an import places, as a repair names it. HolyArrs names the media by the
/// slots it placed (`target_slot_ids`), and a HolyArrs repair attempt charges the slot
/// ids it re-searched, so recording the import's media lets a waiting replacement
/// attempt link at adoption. An `episodes` import returns the deduped sorted union of
/// the placed steps' slot ids, kind `"episode"`; any other kind, and an import with no
/// slot ids after placement, return `None`.
// ponytail: movie repair attempts charge the title id while imports name only slot ids;
// linking movies would need a slot→title walk, so the ceiling is that movie
// replacements never link.
pub fn import_media(import: &Import) -> Option<(&'static str, Vec<i64>)> {
    if import.kind != "episodes" {
        return None;
    }
    let mut ids: Vec<i64> = placed_steps(import)
        .into_iter()
        .flat_map(|step| step.target_slot_ids.iter().copied())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    (!ids.is_empty()).then_some(("episode", ids))
}

/// Whether an import ended with files placed: done or partly done.
pub fn settled(import: &Import) -> bool {
    matches!(import.state.as_str(), "done" | "partly_done")
}

/// The most recent imports: HolyArrs keeps them and gives the newest `limit`
/// (`ORDER BY id DESC LIMIT ?`; `limit` runs 1-500, anything else the endpoint's
/// default of 20). It pages by nothing — see [`window_complete`] for what a read
/// proves to a caller that keeps a cursor.
// ponytail: one read per trigger; a burst larger than the cap waits for the next
// webhook or the daily reconciliation.
pub async fn imports(http: &Client, arr: &Arr, limit: i64) -> Result<Vec<Import>, Error> {
    let s = Session::open(http, arr).await?;
    let page: ImportsPage =
        fetch(s.call(Method::GET, "imports").query(&[("limit", limit)])).await?;
    Ok(page.imports)
}

/// Whether a read of the newest imports saw every import above `cursor`: fewer
/// rows than `limit` came back, so the endpoint holds nothing older, or the
/// oldest row sits at or below `cursor`, so nothing unconverted hides below the
/// window. A full window reaching above the cursor proves nothing — HolyArrs
/// pages by nothing — so a caller keeping a cursor must not move it past imports
/// such a window may hide.
pub fn window_complete(cursor: i64, limit: i64, window: &[Import]) -> bool {
    if usize::try_from(limit).is_ok_and(|limit| window.len() < limit) {
        return true;
    }
    window
        .iter()
        .map(|import| import.id)
        .min()
        .is_some_and(|min| min <= cursor)
}

#[derive(Debug, Deserialize)]
struct DownloadsPage {
    #[serde(default)]
    downloads: Vec<Download>,
}

#[derive(Debug, Deserialize)]
struct Download {
    #[serde(rename = "ID")]
    id: i64,
    #[serde(rename = "ExternalID", default)]
    external_id: Option<String>,
    /// The release the download fetched; `None` when the client kept none.
    #[serde(rename = "ReleaseID", default)]
    release_id: Option<i64>,
    /// `queued`, `downloading`, `paused`, `finished`, `failed`, …
    #[serde(rename = "State", default)]
    state: String,
    /// The slots the download fills; a pack fills several.
    #[serde(rename = "SlotIDs", default)]
    slot_ids: Vec<i64>,
}

/// The newest downloads HolyArrs lists — the window every read below filters. The
/// limit and its ceiling live here once.
// ponytail: reads the newest 200 downloads; an import older than that window has no job
// to adopt against anyway (the download is cleared after import), the download that
// produced a broken file is cleared after import too, so an old repair may find nothing
// to blocklist and just search, and an older replacement download is not seen, but a
// slot its state already moves covers that.
async fn recent_downloads(s: &Session<'_>) -> Result<Vec<Download>, Error> {
    let page: DownloadsPage =
        fetch(s.call(Method::GET, "downloads").query(&[("limit", 200)])).await?;
    Ok(page.downloads)
}

/// The external id HolyArrs holds for download `download_id`: for a SAB download that
/// is the nzobid it was given — one of our job ids. `None` when the download is gone
/// or its client kept no external id.
pub async fn download_external_id(
    http: &Client,
    arr: &Arr,
    download_id: i64,
) -> Result<Option<String>, Error> {
    let s = Session::open(http, arr).await?;
    Ok(recent_downloads(&s)
        .await?
        .into_iter()
        .find(|d| d.id == download_id)
        .and_then(|d| d.external_id)
        .filter(|id| !id.is_empty()))
}

/// The download whose external id is `external_id` (one of our job ids) and the release
/// it fetched, as `(download_id, release_id)`. `None` when no listed download carries that
/// external id, or it kept no release: there is then no release to turn down.
pub async fn download_for_job(
    http: &Client,
    arr: &Arr,
    external_id: &str,
) -> Result<Option<(i64, i64)>, Error> {
    let s = Session::open(http, arr).await?;
    Ok(recent_downloads(&s)
        .await?
        .into_iter()
        .find(|d| {
            d.external_id
                .as_deref()
                .is_some_and(|id| id.eq_ignore_ascii_case(external_id))
        })
        .and_then(|d| Some((d.id, d.release_id?))))
}

/// Download states that mean HolyArrs is still fetching, so the slot they name is being
/// filled rather than settled.
const ACTIVE_DOWNLOAD: [&str; 4] = ["queued", "downloading", "paused", "stalled"];

/// Whether HolyArrs is fetching `slot_id` now: a listed download names the slot among its
/// `SlotIDs` and is still in an active state.
pub async fn active_download_for_slot(
    http: &Client,
    arr: &Arr,
    slot_id: i64,
) -> Result<bool, Error> {
    let s = Session::open(http, arr).await?;
    Ok(recent_downloads(&s)
        .await?
        .iter()
        .any(|d| ACTIVE_DOWNLOAD.contains(&d.state.as_str()) && d.slot_ids.contains(&slot_id)))
}

#[derive(Debug, Deserialize)]
struct SearchPage {
    #[serde(default)]
    job_ids: Vec<i64>,
}

#[derive(Debug, Deserialize)]
struct RescanPage {
    #[serde(rename = "job_id", default)]
    job_id: Option<i64>,
}

/// Hand-searches one slot of `title_id`, choosing a release rather than only listing
/// candidates. On a slot whose file is gone from disk this re-acquires it (the slot moves
/// to `searching`, then `chosen`, `downloading`, `importing`, `in_library`, and the new
/// import replaces the old file). Returns the job ids queued.
pub async fn search_slot(
    http: &Client,
    arr: &Arr,
    title_id: i64,
    slot_id: i64,
) -> Result<Vec<i64>, Error> {
    let s = Session::open(http, arr).await?;
    let page: SearchPage = fetch(
        s.call(Method::POST, &format!("titles/{title_id}/search"))
            .json(&json!({ "slot_id": slot_id, "choose": true })),
    )
    .await?;
    Ok(page.job_ids)
}

/// Turns `release_id` down so HolyArrs never fetches it again — the blocklist equivalent.
/// `reason` is shown to the user and capped by HolyArrs at 500 characters.
pub async fn turn_down(
    http: &Client,
    arr: &Arr,
    release_id: i64,
    reason: &str,
) -> Result<(), Error> {
    let s = Session::open(http, arr).await?;
    send(
        s.call(Method::POST, &format!("releases/{release_id}/turn-down"))
            .json(&json!({ "reason": reason })),
    )
    .await
}

/// Asks HolyArrs to rescan `title_id`, refreshing its episode list and folder. Returns the
/// queued job id.
pub async fn rescan_title(http: &Client, arr: &Arr, title_id: i64) -> Result<i64, Error> {
    let s = Session::open(http, arr).await?;
    let page: RescanPage =
        fetch(s.call(Method::POST, &format!("titles/{title_id}/rescan"))).await?;
    page.job_id
        .ok_or(Error::Unexpected("rescan answered without a job id"))
}

/// How the rescan wait polls for a file-record flip: how long the flip gets in total,
/// and how often the record is re-read.
#[derive(Clone, Copy, Debug)]
pub struct RescanWait {
    /// How long in total the record gets to flip before a search that trusts it would
    /// no-op.
    pub timeout: Duration,
    /// How often the record is re-read while the wait runs.
    pub poll: Duration,
}

impl Default for RescanWait {
    /// A live instance flips the record in about 10-18 s; a minute leaves room for a
    /// slow disk and a queued job, and two seconds re-reads often enough to keep the
    /// wait short.
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            poll: Duration::from_secs(2),
        }
    }
}

/// Asks HolyArrs to rescan `title_id`, then waits until the file record of the slot
/// holding the media reads `missing` — the state its hand search trusts to re-acquire
/// a gone copy. HolyArrs flips the record only on a rescan, and its search trusts the
/// record rather than the disk, so a search against a record that still reads
/// `present` is a silent no-op: the rescan goes first and the search follows only once
/// the record agrees with the disk.
///
/// The rescan is sent even when the record already reads `missing`: it is cheap and
/// idempotent, and it guarantees the flip whoever rescanned when; the first poll then
/// returns at once. `kind` names the view that shows the slot's file — a show's slots
/// come from its episode list, a movie's from its title view.
pub async fn rescan_and_wait_missing(
    http: &Client,
    arr: &Arr,
    title_id: i64,
    slot_id: i64,
    kind: &str,
    wait: RescanWait,
) -> Result<(), Error> {
    rescan_title(http, arr, title_id).await?;
    let deadline = tokio::time::Instant::now() + wait.timeout;
    loop {
        match slot_file(http, arr, title_id, slot_id, kind).await? {
            // The record reads missing: the search re-acquires the gone copy. A slot
            // the view shows without a file record (its id gone, or the record removed)
            // has nothing present to trust either, and the search is at worst a no-op.
            FileRecord::Missing | FileRecord::Unheld => return Ok(()),
            FileRecord::Held(state) if tokio::time::Instant::now() >= deadline => {
                return Err(Error::RescanTimeout(state));
            }
            FileRecord::Held(_) => {}
        }
        tokio::time::sleep(wait.poll).await;
    }
}

/// Rescans `title_id`, waits for the file record of the slot holding the media to read
/// `missing`, then hand-searches the slot: the whole sequence a HolyArrs re-acquisition
/// of a gone file runs, with [`RescanWait::default`]'s wait. A wait that runs out is
/// [`Error::RescanTimeout`] and the search is not sent; each caller keeps its own policy
/// for the error.
pub async fn rescan_then_search(
    http: &Client,
    arr: &Arr,
    title_id: i64,
    slot_id: i64,
    kind: &str,
) -> Result<(), Error> {
    rescan_and_wait_missing(http, arr, title_id, slot_id, kind, RescanWait::default()).await?;
    search_slot(http, arr, title_id, slot_id).await.map(|_| ())
}

/// What the slot's file record reads while the rescan wait runs.
enum FileRecord {
    /// Gone from disk: the state the hand search trusts to re-acquire.
    Missing,
    /// The slot names no file the view shows: nothing present to trust.
    Unheld,
    /// Any other state (`present`, `replaced`, …): a search would no-op.
    Held(String),
}

/// The file record of one slot, from the view that shows its kind's slots: a show's
/// from its episode list, a movie's from its title view.
async fn slot_file(
    http: &Client,
    arr: &Arr,
    title_id: i64,
    slot_id: i64,
    kind: &str,
) -> Result<FileRecord, Error> {
    let s = Session::open(http, arr).await?;
    let slots: Vec<SlotView> = if kind == "show" {
        let page: EpisodesPage = fetch(
            s.library_list(&format!("titles/{title_id}/episodes"))
                .query(&[("files", "1")]),
        )
        .await?;
        page.episodes.into_iter().flat_map(|ep| ep.slots).collect()
    } else {
        title_facts(&s, title_id).await?.slots
    };
    // A slot the view does not show, or one naming no file record, reads as unheld:
    // there is no present record for a search to trust.
    Ok(
        match slots
            .into_iter()
            .find(|slot| slot.id == slot_id)
            .and_then(|slot| slot.file)
        {
            None => FileRecord::Unheld,
            Some(file) if file.state == "missing" => FileRecord::Missing,
            Some(file) => FileRecord::Held(file.state),
        },
    )
}

/// The SAB download clients HolyArrs holds, from GET `downloaders`. It masks the
/// secret, so a client's binding is proven by probe, not by key.
pub fn sab_clients(list: &Value) -> Vec<SabClient> {
    list["downloaders"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| {
            d["kind"]
                .as_str()
                .is_some_and(|k| k.eq_ignore_ascii_case("sabnzbd"))
                || d["protocol"]
                    .as_str()
                    .is_some_and(|p| p.eq_ignore_ascii_case("usenet"))
        })
        .filter_map(sab_client)
        .collect()
}

fn sab_client(d: &Value) -> Option<SabClient> {
    let (host, port, use_ssl, url_base) = split_url(d["url"].as_str()?.trim())?;
    // Each category names the media it downloads into; a blank one falls back to the
    // show category, and none at all leaves the client uncategorized.
    let mut categories: Vec<(String, &'static [Kind])> = Vec::new();
    let mut push = |name: Option<&str>, media: &'static [Kind]| {
        let Some(name) = name.map(str::trim).filter(|n| !n.is_empty()) else {
            return;
        };
        if !categories.iter().any(|(c, _)| c.eq_ignore_ascii_case(name)) {
            categories.push((name.to_owned(), media));
        }
    };
    let field = |name: &str| d[name].as_str();
    push(field("category_shows"), &[Kind::Video][..]);
    push(field("category_movies"), &[Kind::Video][..]);
    push(field("category_music"), &[Kind::Audio][..]);
    push(field("category"), &[Kind::Video][..]);
    Some(SabClient {
        id: d["id"].as_i64()?,
        name: d["name"].as_str().unwrap_or_default().to_owned(),
        // HolyArrs lists the downloaders it sends to; a disabled one stays listed but
        // its jobs never reach us, and discovery surfaces that as queue silence.
        enabled: true,
        uncategorized: categories.is_empty(),
        categories,
        host,
        port,
        use_ssl,
        url_base,
        // HolyArrs masks it; the probe proves the binding instead.
        api_key: None,
    })
}

/// Splits `scheme://host:port/base` into the parts a SAB client record carries.
fn split_url(url: &str) -> Option<(String, u16, bool, String)> {
    let (rest, use_ssl) = match url.split_once("://") {
        Some(("https", r)) => (r, true),
        Some(("http", r)) => (r, false),
        _ => return None,
    };
    let (authority, base) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_owned(), p.parse().ok()?),
        None => (authority.to_owned(), if use_ssl { 443 } else { 80 }),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, use_ssl, base.trim_matches('/').to_owned()))
}

/// Creates or updates the alert that sends us HolyArrs' moments. The secret is the
/// instance's API key: HolyArrs stores it, and we verify its signatures with it.
pub async fn upsert_alert(http: &Client, arr: &Arr, name: &str, url: &str) -> Result<(), Error> {
    let s = Session::open(http, arr).await?;
    let page: Value = fetch(s.call(Method::GET, "alerts")).await?;
    let id = page["alerts"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| {
            a["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(name))
        })
        .and_then(|a| a["id"].as_i64());
    let body = json!({
        "name": name,
        "kind": "webhook",
        "enabled": true,
        "moments": MOMENTS,
        "url": url,
        "secret": arr.api_key,
        "webhook_auth": "sign",
        // Our docker-network address is local to it; without this it refuses the URL.
        "allow_local_network": true,
    });
    let request = match id {
        Some(id) => s.call(Method::PUT, &format!("alerts/{id}")),
        None => s.call(Method::POST, "alerts"),
    };
    send(request.json(&body)).await
}

/// Asks HolyArrs to test download client `id` against `url` with `secret`, saving
/// nothing: the marked url makes the test's version check arrive at us, which is the
/// evidence that the client really reaches this app. HolyArrs answers the test from
/// the client's saved name too, so it comes along.
pub async fn probe(
    http: &Client,
    arr: &Arr,
    id: i64,
    name: &str,
    url: &str,
    secret: &str,
) -> Result<(), Error> {
    let s = Session::open(http, arr).await?;
    send(
        s.call(Method::POST, &format!("downloaders/{id}/test"))
            .json(&json!({ "name": name, "url": url, "secret": secret })),
    )
    .await
}

/// The saved download client `id`: its name and the url it is saved with.
pub async fn downloader(http: &Client, arr: &Arr, id: i64) -> Result<(String, String), Error> {
    let s = Session::open(http, arr).await?;
    let page: Value = fetch(s.call(Method::GET, "downloaders")).await?;
    page["downloaders"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|d| d["id"].as_i64() == Some(id))
        .and_then(|d| {
            Some((
                d["name"].as_str()?.to_owned(),
                d["url"].as_str()?.to_owned(),
            ))
        })
        .filter(|(_, url)| !url.is_empty())
        .ok_or(Error::Unexpected("the download client has no url"))
}

/// The files HolyArrs' library holds, for reconciling the files we think it owns.
///
/// HolyArrs lists files per title, not flat: a show's episodes carry their files
/// (with `files=1`), a movie's title view carries its copies' files, and both name
/// the file relative to its library folder — the folder comes from the file's
/// version, the folder path from `library-folders`.
///
/// Music is the gap: track slots carry a file id but never a path, so a music file
/// cannot join an inventory. When any owned track has a file behind it, the walk
/// fails instead of returning a list that would make those files look deleted.
pub async fn library_files(http: &Client, arr: &Arr) -> Result<Vec<LibraryFile>, Error> {
    let s = Session::open(http, arr).await?;
    let roots = folders(&s).await?;
    let owned = owned_titles(&s).await?;
    no_music_files(&s, &owned).await?;
    let mut files = Vec::new();
    for item in &owned {
        match item.kind.as_str() {
            "show" => files.extend(show_files(&s, &roots, item.id).await?),
            "movie" => files.extend(movie_files(&s, &roots, item.id).await?),
            // An artist or an album no track file sits behind holds nothing to list.
            "artist" | "album" => {}
            _ => {
                return Err(Error::Unexpected(
                    "an owned title of a kind without a file listing",
                ));
            }
        }
    }
    Ok(files)
}

/// Where a library file sits: the title and slot that hold it, the slot's state, and the
/// file as the view shows it (its id, path under the library folder, and state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedSlot {
    pub title_id: i64,
    /// `show` or `movie`.
    pub kind: String,
    pub slot_id: i64,
    /// `wanted`, `searching`, `chosen`, `downloading`, `importing`, `in_library`, …
    pub slot_state: String,
    /// The download the slot is fetching now, when the view names one (a movie's title view
    /// does; an episode's slot view does not).
    pub active_download_id: Option<i64>,
    pub file_id: i64,
    pub relative_path: String,
    /// `present`, `missing`, `gone`, `replaced`.
    pub file_state: String,
}

/// Finds the slot of an owned title that holds library file `file_id`, scanning each show's
/// episodes and each movie's copies. `None` when no owned show or movie slot references the
/// file. Artists and albums carry no file listing, so their files are never located; a file
/// the library no longer references at all is not found either.
// ponytail: scans every owned show and movie, one request each; repair is rare and bounded,
// so a direct file lookup endpoint (when HolyArrs adds one) would replace the walk.
pub async fn slot_of_file(
    http: &Client,
    arr: &Arr,
    file_id: i64,
) -> Result<Option<LocatedSlot>, Error> {
    let s = Session::open(http, arr).await?;
    let owned = owned_titles(&s).await?;
    for item in &owned {
        if item.kind != "show" && item.kind != "movie" {
            continue;
        }
        let slots: Vec<SlotView> = if item.kind == "show" {
            let page: EpisodesPage = fetch(
                s.library_list(&format!("titles/{}/episodes", item.id))
                    .query(&[("files", "1")]),
            )
            .await?;
            page.episodes.into_iter().flat_map(|ep| ep.slots).collect()
        } else {
            title_facts(&s, item.id).await?.slots
        };
        if let Some(slot) = slots.into_iter().find(|slot| slot_holds(slot, file_id)) {
            return Ok(Some(located(item, &slot, file_id)));
        }
    }
    Ok(None)
}

/// Whether `slot` is the one holding library file `file_id`, by its file object or its
/// file id alone (a gone file may be named by the slot but carry no view).
fn slot_holds(slot: &SlotView, file_id: i64) -> bool {
    slot.file.as_ref().is_some_and(|f| f.id == file_id) || slot.file_id == Some(file_id)
}

fn located(item: &OwnedItem, slot: &SlotView, file_id: i64) -> LocatedSlot {
    let file = slot.file.as_ref();
    LocatedSlot {
        title_id: item.id,
        kind: item.kind.clone(),
        slot_id: slot.id,
        slot_state: slot.state.clone(),
        active_download_id: slot.active_download_id,
        file_id,
        relative_path: file.map_or_default(|f| f.relative_path.clone()),
        file_state: file.map_or_default(|f| f.state.clone()),
    }
}

#[derive(Debug, Deserialize)]
struct FoldersPage {
    #[serde(default)]
    library_folders: Vec<Folder>,
}

#[derive(Debug, Deserialize)]
struct Folder {
    id: i64,
    path: String,
}

#[derive(Debug, Deserialize)]
struct OwnedPage {
    #[serde(default)]
    items: Vec<OwnedItem>,
}

#[derive(Debug, Deserialize)]
struct OwnedItem {
    id: i64,
    kind: String,
}

/// A title as the inventory walk needs it: its versions (each lives in one library
/// folder) and, for a movie, the files of its slots.
#[derive(Debug, Deserialize)]
struct TitleFacts {
    #[serde(default)]
    versions: Vec<VersionRef>,
    #[serde(default)]
    slots: Vec<SlotView>,
}

#[derive(Debug, Deserialize)]
struct VersionRef {
    id: i64,
    #[serde(rename = "library_folder_id", default)]
    library_folder_id: i64,
}

/// One slot of an episode or a movie copy, as the title and episode views show it.
#[derive(Debug, Deserialize)]
struct SlotView {
    #[serde(default)]
    id: i64,
    #[serde(rename = "version_id", default)]
    version_id: i64,
    /// `searching`, `chosen`, `downloading`, `importing`, `in_library`, …; repair reads
    /// it to tell a replacement already underway from a settled slot.
    #[serde(default)]
    state: String,
    #[serde(rename = "file_id", default)]
    file_id: Option<i64>,
    /// The download the slot is fetching now, when the title view shows one.
    #[serde(rename = "active_download_id", default)]
    active_download_id: Option<i64>,
    #[serde(default)]
    file: Option<SlotFile>,
}

/// A library file as the views show it: its id, its path under the library folder
/// and its state. Only a `present` file is in the library.
#[derive(Debug, Deserialize)]
struct SlotFile {
    #[serde(rename = "ID")]
    id: i64,
    #[serde(rename = "RelativePath", default)]
    relative_path: String,
    #[serde(rename = "State", default)]
    state: String,
}

#[derive(Debug, Deserialize)]
struct EpisodesPage {
    #[serde(default)]
    episodes: Vec<Episode>,
}

#[derive(Debug, Deserialize)]
struct Episode {
    #[serde(default)]
    slots: Vec<SlotView>,
}

#[derive(Debug, Deserialize)]
struct AlbumsPage {
    #[serde(default)]
    albums: Vec<Album>,
}

#[derive(Debug, Deserialize)]
struct Album {
    id: i64,
}

#[derive(Debug, Deserialize)]
struct TracksPage {
    #[serde(default)]
    tracks: Vec<Track>,
}

#[derive(Debug, Deserialize)]
struct Track {
    #[serde(default)]
    slots: Vec<SlotView>,
}

/// The library folders by id: each file's folder holds its absolute path.
async fn folders(s: &Session<'_>) -> Result<BTreeMap<i64, String>, Error> {
    let page: FoldersPage = fetch(s.library_list("library-folders")).await?;
    Ok(page
        .library_folders
        .into_iter()
        .map(|f| (f.id, f.path))
        .collect())
}

/// The instance's library-folder paths, trimmed. The shared `root_folders`
/// routes HolyArr here: HolyArrs' native API does not serve the sonarr-style
/// `rootfolder`; `library-folders` is its folder surface.
pub(crate) async fn root_folder_paths(s: &Session<'_>) -> Result<Vec<String>, Error> {
    Ok(folders(s)
        .await?
        .into_values()
        .map(|path| path.trim_end_matches('/').to_owned())
        .collect())
}

/// The titles the library owns, by kind.
async fn owned_titles(s: &Session<'_>) -> Result<Vec<OwnedItem>, Error> {
    let page: OwnedPage = fetch(s.library_list("titles/owned")).await?;
    Ok(page.items)
}

/// Fails when music files are in use. HolyArrs' track slots name a file's id but
/// never its path, so music files cannot join an inventory; returning a list that
/// left them out would make the files we own there look deleted.
async fn no_music_files(s: &Session<'_>, owned: &[OwnedItem]) -> Result<(), Error> {
    // An album item names its artist, so both kinds collect into one set of artists.
    let artists: BTreeSet<i64> = owned
        .iter()
        .filter(|i| i.kind == "artist" || i.kind == "album")
        .map(|i| i.id)
        .collect();
    for artist in artists {
        let albums: AlbumsPage = fetch(s.library_list(&format!("titles/{artist}/albums"))).await?;
        for album in albums.albums {
            let album_id = album.id;
            let tracks: TracksPage =
                fetch(s.library_list(&format!("albums/{album_id}/tracks"))).await?;
            if tracks
                .tracks
                .iter()
                .any(|t| t.slots.iter().any(|slot| slot.file_id.is_some()))
            {
                return Err(Error::Unexpected(
                    "HolyArrs lists music track file ids but not their paths, so its library \
                     cannot be inventoried while music files exist",
                ));
            }
        }
    }
    Ok(())
}

/// A show's files: the title's versions map each version to its library folder,
/// the episodes carry the files.
async fn show_files(
    s: &Session<'_>,
    roots: &BTreeMap<i64, String>,
    id: i64,
) -> Result<Vec<LibraryFile>, Error> {
    let facts = title_facts(s, id).await?;
    let by_version = version_folders(&facts);
    let page: EpisodesPage = fetch(
        s.library_list(&format!("titles/{id}/episodes"))
            .query(&[("files", "1")]),
    )
    .await?;
    let mut files = Vec::new();
    for episode in page.episodes {
        for slot in episode.slots {
            if let Some(file) = slot.file {
                files.extend(present(&file, slot.version_id, roots, &by_version)?);
            }
        }
    }
    Ok(files)
}

/// A movie's files: its title view carries the copies' files and the versions.
async fn movie_files(
    s: &Session<'_>,
    roots: &BTreeMap<i64, String>,
    id: i64,
) -> Result<Vec<LibraryFile>, Error> {
    let facts = title_facts(s, id).await?;
    let by_version = version_folders(&facts);
    let mut files = Vec::new();
    for slot in facts.slots {
        if let Some(file) = slot.file {
            files.extend(present(&file, slot.version_id, roots, &by_version)?);
        }
    }
    Ok(files)
}

async fn title_facts(s: &Session<'_>, id: i64) -> Result<TitleFacts, Error> {
    fetch(s.library_list(&format!("titles/{id}"))).await
}

/// Each version's library folder, so a file's folder is the one its version lives in.
fn version_folders(facts: &TitleFacts) -> BTreeMap<i64, i64> {
    facts
        .versions
        .iter()
        .map(|v| (v.id, v.library_folder_id))
        .collect()
}

/// A file HolyArrs counts in its library — present, with a path, in a folder we know —
/// as an absolute path; `None` for a file the library does not hold.
fn present(
    file: &SlotFile,
    version_id: i64,
    roots: &BTreeMap<i64, String>,
    by_version: &BTreeMap<i64, i64>,
) -> Result<Option<LibraryFile>, Error> {
    if file.state != "present" {
        return Ok(None);
    }
    if file.relative_path.is_empty() {
        // HolyArrs trims paths from callers without library rights; our key has them.
        return Err(Error::Unexpected("a library file without a path"));
    }
    let folder = *by_version.get(&version_id).ok_or(Error::Unexpected(
        "a file whose version is not in its title",
    ))?;
    let root = roots.get(&folder).ok_or(Error::Unexpected(
        "a file whose library folder is not listed",
    ))?;
    Ok(Some(LibraryFile {
        id: file.id,
        path: format!(
            "{}/{}",
            root.trim_end_matches('/'),
            file.relative_path.trim_start_matches('/')
        ),
    }))
}

// Repair: the HolyArrs side of `crate::repair`. HolyArrs is multi-media — one instance
// covers shows, movies and music — and its history does not carry download ids, so
// repair locates the media by the library file id we recorded and re-acquires it
// through the native slot search rather than through a `Shape`.

/// Where HolyArrs holds the media: the title and slot of its file, the title's kind
/// (`show` or `movie`, which view shows the slot's file), the slot's state when we
/// located it, and the download the slot was fetching, if the view named one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HolySlot {
    title_id: i64,
    slot_id: i64,
    kind: String,
    slot_state: String,
    active_download_id: Option<i64>,
}

/// A HolyArrs slot whose file is gone is re-acquired by a hand search only while its copy is
/// gone; these are the states a replacement search or fetch is already moving the slot through.
const HOLYARR_UNDERWAY: [&str; 5] = ["searching", "chosen", "downloading", "stalled", "importing"];

/// Why [`turn_down`] refuses a release that produced a broken file.
const HOLYARR_TURN_DOWN: &str = "the file this release produced was broken; infinidysk is \
                                 searching for a replacement";

/// The media HolyArrs holds at library file `file_id`, located by scanning its owned shows
/// and movies for the slot that references the file. `None` when no owned show or movie slot
/// references it (artists and albums carry no file listing, and a file the library no longer
/// references is not found). The slot's state and the title kind come from that scan.
pub(crate) async fn owner(
    http: &Client,
    arr: &Arr,
    recorded_file: Option<i64>,
) -> Result<Option<Owner>, Error> {
    let Some(file_id) = recorded_file else {
        return Ok(None);
    };
    let Some(slot) = slot_of_file(http, arr, file_id).await? else {
        return Ok(None);
    };
    let media = match slot.kind.as_str() {
        // A holyarr episode is addressed by its slot; the title stands in for the series and
        // there is no season to carry, so the ids feed only the shared search limit.
        "show" => Media::Episodes {
            ids: vec![slot.slot_id],
            series: slot.title_id,
            season: 0,
        },
        "movie" => Media::Movie(slot.title_id),
        _ => return Ok(None),
    };
    let current = Some(MediaFile {
        id: slot.file_id,
        path: slot.relative_path,
        date_added: None,
        movie_id: None,
        album_id: None,
        artist_id: None,
        book_id: None,
        author_id: None,
    });
    Ok(Some(Owner {
        media,
        imported_path: current.as_ref().map_or_default(|f| f.path.clone()),
        imported_at: None,
        recorded_file: Some(file_id),
        current,
        target: RepairTarget::HolyArr(HolySlot {
            title_id: slot.title_id,
            slot_id: slot.slot_id,
            kind: slot.kind.clone(),
            slot_state: slot.slot_state,
            active_download_id: slot.active_download_id,
        }),
    }))
}

/// Whether a HolyArrs slot is moving through a replacement: its state is one a search or
/// fetch carries it through, or the slot view named a download it is fetching.
pub(crate) fn moving(slot: &HolySlot) -> bool {
    HOLYARR_UNDERWAY.contains(&slot.slot_state.as_str()) || slot.active_download_id.is_some()
}

/// The replacement HolyArrs already has, if any: its slot is moving through a search or
/// fetch (its state, a download the slot view names, or a listed download still fetching
/// it). Only reads from the Arr.
pub(crate) async fn underway(
    http: &Client,
    arr: &Arr,
    slot: &HolySlot,
) -> Result<Option<Underway>, Error> {
    let moving = moving(slot) || active_download_for_slot(http, arr, slot.slot_id).await?;
    Ok(moving.then_some(Underway::Queued { download: None }))
}

/// What HolyArrs' blocklist step sends, found with reads only: HolyArrs keeps no grab
/// history. The download that fetched the broken file carries our job id as its external
/// id and names the release to turn down. Its blocklist keeps no history id, so there
/// is nothing to wait from.
pub(crate) async fn plan(s: &Session<'_>, job: &str) -> Result<Plan, Error> {
    if let Some((_, release_id)) = download_for_job(s.http, s.arr, job).await? {
        return Ok(Plan::Blocklist {
            grab: release_id,
            since: None,
        });
    }
    tracing::warn!(
        arr = %s.arr.name,
        reason = "no download for the job",
        "could not blocklist the broken release; searching now"
    );
    Ok(Plan::Search)
}

/// Carries out HolyArrs' blocklist plan: `grab` is the release that produced the broken
/// file, and turning it down keeps HolyArrs from fetching it again.
pub(crate) async fn blocklist(
    s: &Session<'_>,
    grab: i64,
    since: Option<i64>,
) -> Result<Option<i64>, Error> {
    turn_down(s.http, s.arr, grab, HOLYARR_TURN_DOWN).await?;
    Ok(since)
}

/// Hand-searches the HolyArrs slot that held the owner's file. It re-acquires only while the
/// copy is gone from disk; the new import replaces the old file, so there is no delete.
/// The rescan goes first and the search waits for the record to read missing, as
/// [`rescan_then_search`] runs it.
pub(crate) async fn search(s: &Session<'_>, slot: &HolySlot) -> Result<(), Error> {
    rescan_then_search(s.http, s.arr, slot.title_id, slot.slot_id, &slot.kind).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Computed with the same construction HolyArrs signs with (python hmac/sha256):
    /// key `test-secret`, message `1700000000.deadbeefdeadbeef.{"moment":"import"}`.
    const VECTOR: &str = "84f441286914d2ca5423853756b7daaa23cff07579b6bb8ad3cd492efb9a42f1";

    fn sig(secret: &str, ts: &str, delivery: &str, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{ts}.{delivery}.").as_bytes());
        mac.update(body);
        format!("sha256={}", hex(&mac.finalize().into_bytes()))
    }

    #[test]
    fn accepts_a_good_signature_and_refuses_tampering() {
        let body = br#"{"moment":"import"}"#;
        let good = sig("test-secret", "1700000000", "deadbeefdeadbeef", body);
        assert_eq!(
            verify_signature(
                "test-secret",
                "1700000000",
                "deadbeefdeadbeef",
                &good,
                body,
                1_700_000_000
            ),
            Ok(())
        );
        // The published vector matches our construction.
        assert!(good.ends_with(VECTOR));
        // A changed body does not verify.
        assert!(
            verify_signature(
                "test-secret",
                "1700000000",
                "deadbeefdeadbeef",
                &good,
                br#"{"moment":"delete"}"#,
                1_700_000_000
            )
            .is_err()
        );
        // Nor does another key.
        assert!(
            verify_signature(
                "other-secret",
                "1700000000",
                "deadbeefdeadbeef",
                &good,
                body,
                1_700_000_000
            )
            .is_err()
        );
    }

    #[test]
    fn refuses_old_timestamps_and_malformed_headers() {
        let body = b"{}";
        let good = sig("s", "1700000000", "d", body);
        assert!(
            verify_signature("s", "1700000000", "d", &good, body, 1_700_000_000 + 301).is_err()
        );
        assert!(
            verify_signature("s", "1700000000", "d", &good, body, 1_700_000_000 - 301).is_err()
        );
        assert!(verify_signature("s", "not-a-number", "d", &good, body, 1_700_000_000).is_err());
        assert!(verify_signature("s", "1700000000", "d", "bare-hex", body, 1_700_000_000).is_err());
        // The boundary itself is accepted.
        assert!(verify_signature("s", "1700000000", "d", &good, body, 1_700_000_000 + 300).is_ok());
    }

    #[test]
    fn parses_an_alert_payload() {
        let body = br#"{"moment":"import","event_kind":"import_done","subject":"s","text":"t",
            "at":"2026-12-11T00:00:00Z","show":{"id":94,"name":"Sample Show"},
            "episodes":[{"season":1,"number":2}],"data":{"paths":["cut/to/last"]}}"#;
        let a: Alert = serde_json::from_slice(body).unwrap();
        assert_eq!(a.moment, "import");
        assert_eq!(a.event_kind.as_deref(), Some("import_done"));
        assert_eq!(a.show.as_ref().map(|s| s.id), Some(94));
        assert!(!a.test);
    }

    #[test]
    fn placed_steps_take_only_what_landed() {
        let body = r#"{"ID":2798,"DownloadID":2614,"FromPath":"/data/remote/infinidysk/completed-symlinks/tv",
            "Kind":"episodes","State":"partly_done",
            "Plan":[
                {"source_file":"/d/tv/A/a.mkv","target_slot_ids":[1],"target_path":"/data/TV Shows/TV/A/S01E01.mkv","method":"hardlink","move":true},
                {"source_file":"/d/tv/A/b.mkv","target_slot_ids":[2],"target_path":"/data/TV Shows/TV/A/S01E02.mkv","method":"refuse"},
                {"source_file":"/d/tv/A/c.mkv","target_slot_ids":[3],"target_path":"","method":"hardlink"},
                {"source_file":"/d/tv/A/d.mkv","target_slot_ids":[4],"target_path":"/data/TV Shows/TV/A/S01E04.mkv","method":"copy"}
            ],
            "Result":[
                {"source_file":"/d/tv/A/a.mkv","outcome":"placed"},
                {"source_file":"/d/tv/A/b.mkv","outcome":"refused"},
                {"source_file":"/d/tv/A/d.mkv","outcome":"placed"}
            ]}"#;
        let import: Import = serde_json::from_str(body).unwrap();
        assert!(settled(&import));
        let steps = placed_steps(&import);
        let paths: Vec<&str> = steps.iter().map(|s| s.target_path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/data/TV Shows/TV/A/S01E01.mkv",
                "/data/TV Shows/TV/A/S01E04.mkv"
            ]
        );
        assert_eq!(steps[0].source_file, "/d/tv/A/a.mkv");
    }

    #[test]
    fn an_unsettled_import_places_nothing() {
        let body = r#"{"ID":1,"DownloadID":2,"State":"placing","Plan":[]}"#;
        let import: Import = serde_json::from_str(body).unwrap();
        assert!(!settled(&import));
        assert!(placed_steps(&import).is_empty());
    }

    #[test]
    fn reads_holyarrs_downloaders() {
        let list = json!({"downloaders":[
            {"id":3,"name":"Infinidysk","kind":"sabnzbd","protocol":"usenet",
             "url":"http://infinidysk:3000","category":"tv","category_movies":"movies",
             "category_shows":"tv","category_music":"audio"},
            {"id":4,"name":"qBittorrent","kind":"torrent","protocol":"torrent",
             "url":"http://qb:8080","category":"tv"}
        ]});
        let clients = sab_clients(&list);
        assert_eq!(clients.len(), 1);
        let c = &clients[0];
        assert_eq!((c.id, c.name.as_str()), (3, "Infinidysk"));
        assert_eq!(
            (c.host.as_str(), c.port, c.use_ssl, c.url_base.as_str()),
            ("infinidysk", 3000, false, "")
        );
        assert!(!c.uncategorized);
        assert_eq!(c.categories.len(), 3); // tv, movies, audio — shows duplicates tv
        assert_eq!(c.api_key, None);
    }

    #[test]
    fn splits_urls() {
        assert_eq!(
            split_url("https://arr.example/base").unwrap(),
            ("arr.example".to_owned(), 443, true, "base".to_owned())
        );
        assert_eq!(
            split_url("http://h:1234").unwrap(),
            ("h".to_owned(), 1234, false, String::new())
        );
        assert!(split_url("ftp://h").is_none());
        assert!(split_url("http://").is_none());
    }
}
