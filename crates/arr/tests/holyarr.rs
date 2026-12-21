//! The HolyArrs library inventory walk: per-title file listings resolved to
//! absolute paths, and the music gap that fails the walk instead of guessing.
#![allow(clippy::unwrap_used)] // Test helpers outside `#[test]` fns; panics are the assertions.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::Request;
use axum::response::IntoResponse;
use infinidysk_arr::holyarr::{
    Import, RescanWait, active_download_for_slot, download_for_job, import_media, imports,
    library_files, rescan_and_wait_missing, rescan_title, search_slot, slot_of_file, turn_down,
    window_complete,
};
use infinidysk_arr::webhook;
use infinidysk_arr::{Arr, Error, Profile, Requested, owner_of_file, replace};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::net::TcpListener;

/// Answers every call with `answer(path)`; rejects the API key `bad`.
async fn holyarr(answer: impl Fn(&str) -> Option<Value> + Clone + Send + Sync + 'static) -> Arr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handler = {
        let answer = answer.clone();
        move |req: Request| {
            let answer = answer.clone();
            async move {
                let path = req.uri().path().trim_start_matches("/api/v1/");
                if req.headers()["X-Api-Key"] == "bad" {
                    return (axum::http::StatusCode::UNAUTHORIZED).into_response();
                }
                match answer(path) {
                    Some(body) => Json(body).into_response(),
                    None => (axum::http::StatusCode::NOT_FOUND).into_response(),
                }
            }
        }
    };
    let app = axum::Router::new().fallback(handler);
    tokio::spawn(async move { axum::serve(listener, app).await });
    Arr {
        id: uuid::Uuid::nil(),
        name: "holyarr".to_owned(),
        profile: Profile::HolyArr,
        url,
        api_key: "k".to_owned(),
    }
}

/// A healthy instance with two folders, one show and one movie owned; the show
/// holds a present and a gone episode file, the movie a present and a missing
/// copy. Versions 100/200 live in folders 1/2.
fn library() -> Value {
    json!({
        "library-folders": {"library_folders": [
            {"id": 1, "path": "/data/TV"},
            {"id": 2, "path": "/data/Movies"}
        ]},
        "titles/owned": {"items": [
            {"id": 10, "kind": "show"},
            {"id": 20, "kind": "movie"}
        ]},
        "titles/10": {"versions": [{"id": 100, "library_folder_id": 1}], "slots": []},
        "titles/10/episodes": {"episodes": [
            {"slots": [{"version_id": 100, "file_id": 101, "file": {
                "ID": 101, "RelativePath": "Show/Season 1/S01E01.mkv", "State": "present"}}]},
            {"slots": [{"version_id": 100, "file_id": 102, "file": {
                "ID": 102, "RelativePath": "Show/Season 1/S01E02.mkv", "State": "gone"}}]},
            {"slots": [{"version_id": 100, "file_id": null}]}
        ]},
        "titles/20": {
            "versions": [{"id": 200, "library_folder_id": 2}],
            "slots": [
                {"version_id": 200, "file_id": 201, "file": {
                    "ID": 201, "RelativePath": "Movie/Movie.mkv", "State": "present"}},
                {"version_id": 200, "file_id": 202, "file": {
                    "ID": 202, "RelativePath": "Movie/extra.mkv", "State": "missing"}}
            ]
        }
    })
}

fn lookup(table: &Value, path: &str) -> Option<Value> {
    table.get(path).cloned()
}

#[tokio::test]
async fn walks_shows_and_movies_to_absolute_paths() {
    let table = library();
    let arr = holyarr(move |path| lookup(&table, path)).await;
    let files = library_files(&reqwest::Client::new(), &arr).await.unwrap();
    let got: Vec<(i64, String)> = files.iter().map(|f| (f.id, f.path.clone())).collect();
    assert_eq!(
        got,
        vec![
            (101, "/data/TV/Show/Season 1/S01E01.mkv".to_owned()),
            (201, "/data/Movies/Movie/Movie.mkv".to_owned()),
        ],
        "only present files, at library-root + relative path"
    );
}

#[tokio::test]
async fn root_folders_use_the_native_library_surface() {
    let table = library();
    let arr = holyarr(move |path| lookup(&table, path)).await;
    let roots = infinidysk_arr::library::root_folders(&reqwest::Client::new(), &arr)
        .await
        .unwrap();
    assert_eq!(
        roots,
        vec!["/data/TV".to_owned(), "/data/Movies".to_owned()],
        "HolyArrs serves folders from library-folders, not sonarr-style rootfolder"
    );
}

#[tokio::test]
async fn refuses_when_music_files_exist() {
    // An owned album names its artist; the artist's album has a track with a file.
    let table = json!({
        "library-folders": {"library_folders": []},
        "titles/owned": {"items": [{"id": 30, "kind": "album", "mbid": "album-mbid"}]},
        "titles/30/albums": {"albums": [{"id": 300}]},
        "albums/300/tracks": {"tracks": [
            {"slots": [{"version_id": 300, "file_id": 301}]}
        ]}
    });
    let arr = holyarr(move |path| lookup(&table, path)).await;
    let error = library_files(&reqwest::Client::new(), &arr)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("music"),
        "the failure names the music gap: {error}"
    );
}

#[tokio::test]
async fn music_without_files_does_not_block_the_walk() {
    let table = json!({
        "library-folders": {"library_folders": [
            {"id": 1, "path": "/data/TV"}
        ]},
        "titles/owned": {"items": [
            {"id": 30, "kind": "artist"},
            {"id": 10, "kind": "show"}
        ]},
        "titles/30/albums": {"albums": [{"id": 300}]},
        "albums/300/tracks": {"tracks": [
            {"slots": [{"version_id": 300, "file_id": null}]}
        ]},
        "titles/10": {"versions": [{"id": 100, "library_folder_id": 1}], "slots": []},
        "titles/10/episodes": {"episodes": [
            {"slots": [{"version_id": 100, "file_id": 101, "file": {
                "ID": 101, "RelativePath": "Show/S01E01.mkv", "State": "present"}}]}
        ]}
    });
    let arr = holyarr(move |path| lookup(&table, path)).await;
    let files = library_files(&reqwest::Client::new(), &arr).await.unwrap();
    assert_eq!(
        files.len(),
        1,
        "the show still lists; the empty artist adds nothing"
    );
}

#[tokio::test]
async fn registers_its_webhook_alert_with_the_instance_key_as_secret() {
    // The first read finds no alert (create); the second finds one (update).
    let seen: Arc<Mutex<Vec<(String, String, String)>>> = Arc::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handler = {
        let seen = Arc::clone(&seen);
        move |req: Request| {
            let seen = Arc::clone(&seen);
            async move {
                let method = req.method().to_string();
                let path = req.uri().path().trim_start_matches("/api/v1/").to_owned();
                let body = String::from_utf8_lossy(
                    &axum::body::to_bytes(req.into_body(), 65_536)
                        .await
                        .unwrap_or_default(),
                )
                .into_owned();
                // The list answers empty the first time, then holds the alert.
                let alerts = if path == "alerts" && method == "GET" {
                    let n = {
                        seen.lock().unwrap().push((method, path, body));
                        seen.lock().unwrap().len()
                    };
                    if n > 1 {
                        json!({"alerts": [{"id": 7, "name": "infinidysk"}]})
                    } else {
                        json!({"alerts": []})
                    }
                } else {
                    seen.lock().unwrap().push((method, path, body));
                    json!({})
                };
                Json(alerts).into_response()
            }
        }
    };
    let app = axum::Router::new().fallback(handler);
    tokio::spawn(async move { axum::serve(listener, app).await });
    let arr = Arr {
        id: uuid::Uuid::nil(),
        name: "holyarr".to_owned(),
        profile: Profile::HolyArr,
        url,
        api_key: "hak_key".to_owned(),
    };
    let hook = webhook::Hook {
        name: "infinidysk",
        url: "http://infinidysk/api/v1/arr/x/webhook-holyarr",
        username: "u",
        password: "p",
    };
    webhook::register(&reqwest::Client::new(), &arr, &hook)
        .await
        .unwrap();
    webhook::register(&reqwest::Client::new(), &arr, &hook)
        .await
        .unwrap();

    let calls = seen.lock().unwrap().clone();
    // Create: list, then POST. Update: list (now holding the alert), then PUT.
    assert_eq!(
        calls
            .iter()
            .map(|(m, p, _)| format!("{m} {p}"))
            .collect::<Vec<_>>(),
        ["GET alerts", "POST alerts", "GET alerts", "PUT alerts/7"]
    );
    let body: Value = serde_json::from_str(&calls[1].2).unwrap();
    assert_eq!(body["name"], "infinidysk");
    assert_eq!(body["kind"], "webhook");
    assert_eq!(body["enabled"], true);
    assert_eq!(body["url"], hook.url);
    assert_eq!(
        body["secret"], "hak_key",
        "the instance API key signs the deliveries"
    );
    assert_eq!(body["webhook_auth"], "sign");
    assert_eq!(body["allow_local_network"], true);
    let moments: Vec<&str> = body["moments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    assert_eq!(moments, ["import", "delete", "rename"]);
    // The username/password never reach HolyArrs: its webhook signs, it does not Basic-auth.
    assert!(body.get("username").is_none() && body.get("password").is_none());
}

#[tokio::test]
async fn fails_rather_than_guessing_an_unresolvable_file() {
    // The episode's file names a version the title does not carry.
    let table = json!({
        "library-folders": {"library_folders": [{"id": 1, "path": "/data/TV"}]},
        "titles/owned": {"items": [{"id": 10, "kind": "show"}]},
        "titles/10": {"versions": [{"id": 100, "library_folder_id": 1}], "slots": []},
        "titles/10/episodes": {"episodes": [
            {"slots": [{"version_id": 999, "file_id": 101, "file": {
                "ID": 101, "RelativePath": "Show/S01E01.mkv", "State": "present"}}]}
        ]}
    });
    let arr = holyarr(move |path| lookup(&table, path)).await;
    assert!(library_files(&reqwest::Client::new(), &arr).await.is_err());
}

/// A fake HolyArrs that logs every call as `(method, path, body)` and answers through
/// `reply(method, path, body)`; a `None` reply is a 404. The path carries no query string.
async fn holyarr_logged(
    reply: impl Fn(&str, &str, &str) -> Option<Value> + Clone + Send + Sync + 'static,
) -> (Arr, Arc<Mutex<Vec<(String, String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let log: Arc<Mutex<Vec<(String, String, String)>>> = Arc::default();
    let handler = {
        let reply = reply.clone();
        let log = Arc::clone(&log);
        move |req: Request| {
            let reply = reply.clone();
            let log = Arc::clone(&log);
            async move {
                let method = req.method().to_string();
                let path = req.uri().path().to_string();
                let body = String::from_utf8_lossy(
                    &axum::body::to_bytes(req.into_body(), 65_536)
                        .await
                        .unwrap_or_default(),
                )
                .into_owned();
                log.lock()
                    .unwrap()
                    .push((method.clone(), path.clone(), body.clone()));
                match reply(&method, &path, &body) {
                    Some(value) => Json(value).into_response(),
                    None => (axum::http::StatusCode::NOT_FOUND).into_response(),
                }
            }
        }
    };
    let app = axum::Router::new().fallback(handler);
    tokio::spawn(async move { axum::serve(listener, app).await });
    let arr = Arr {
        id: uuid::Uuid::nil(),
        name: "holyarr".to_owned(),
        profile: Profile::HolyArr,
        url,
        api_key: "k".to_owned(),
    };
    (arr, log)
}

/// `method path` for each logged call.
fn calls(log: &Mutex<Vec<(String, String, String)>>) -> Vec<String> {
    log.lock()
        .unwrap()
        .iter()
        .map(|(m, p, _)| format!("{m} {p}"))
        .collect()
}

/// The request body of each logged call, in order.
fn bodies(log: &Mutex<Vec<(String, String, String)>>) -> Vec<String> {
    log.lock()
        .unwrap()
        .iter()
        .map(|(_, _, b)| b.clone())
        .collect()
}

#[tokio::test]
async fn search_slot_posts_a_hand_search_and_returns_job_ids() {
    let (arr, log) = holyarr_logged(|method, path, _body| {
        (method == "POST" && path == "/api/v1/titles/10/search")
            .then(|| json!({ "job_ids": [7, 8] }))
    })
    .await;
    let jobs = search_slot(&reqwest::Client::new(), &arr, 10, 5)
        .await
        .unwrap();
    assert_eq!(jobs, vec![7, 8]);
    assert_eq!(calls(&log), ["POST /api/v1/titles/10/search"]);
    // A hand search chooses a release; it is not a list-only show.
    let body: Value = serde_json::from_str(&bodies(&log)[0]).unwrap();
    assert_eq!(body, json!({ "slot_id": 5, "choose": true }));
}

#[tokio::test]
async fn turn_down_posts_the_reason() {
    let (arr, log) = holyarr_logged(|method, path, _body| {
        (method == "POST" && path == "/api/v1/releases/9/turn-down").then(|| json!({ "id": 9 }))
    })
    .await;
    turn_down(&reqwest::Client::new(), &arr, 9, "broken file")
        .await
        .unwrap();
    let body: Value = serde_json::from_str(&bodies(&log)[0]).unwrap();
    assert_eq!(body, json!({ "reason": "broken file" }));
}

#[tokio::test]
async fn rescan_title_returns_the_job_id() {
    let (arr, _log) = holyarr_logged(|method, path, _body| {
        (method == "POST" && path == "/api/v1/titles/10/rescan").then(|| json!({ "job_id": 3 }))
    })
    .await;
    assert_eq!(
        rescan_title(&reqwest::Client::new(), &arr, 10)
            .await
            .unwrap(),
        3
    );
}

#[tokio::test]
async fn download_for_job_finds_the_release_by_external_id() {
    let downloads = json!({ "downloads": [
        { "ID": 1, "ExternalID": "job", "ReleaseID": 9, "State": "finished", "SlotIDs": [5] },
        { "ID": 2, "ExternalID": "other", "ReleaseID": 10, "State": "downloading", "SlotIDs": [6] },
        { "ID": 3, "ExternalID": "norel", "State": "failed", "SlotIDs": [7] }
    ]});
    let (arr, _log) = holyarr_logged(move |method, path, _body| {
        (method == "GET" && path == "/api/v1/downloads").then(|| downloads.clone())
    })
    .await;
    let http = reqwest::Client::new();
    assert_eq!(
        download_for_job(&http, &arr, "job").await.unwrap(),
        Some((1, 9))
    );
    // No listed download carries this external id.
    assert_eq!(
        download_for_job(&http, &arr, "missing").await.unwrap(),
        None
    );
    // A download that kept no release has nothing to turn down.
    assert_eq!(download_for_job(&http, &arr, "norel").await.unwrap(), None);
}

#[tokio::test]
async fn active_download_for_slot_sees_only_a_fetching_download() {
    let downloads = json!({ "downloads": [
        { "ID": 1, "ExternalID": "job", "ReleaseID": 9, "State": "downloading", "SlotIDs": [5, 6] },
        { "ID": 2, "ExternalID": "x", "State": "finished", "SlotIDs": [7] }
    ]});
    let (arr, _log) = holyarr_logged(move |method, path, _body| {
        (method == "GET" && path == "/api/v1/downloads").then(|| downloads.clone())
    })
    .await;
    let http = reqwest::Client::new();
    // Slot 5 sits in a downloading download's SlotIDs.
    assert!(active_download_for_slot(&http, &arr, 5).await.unwrap());
    // Slot 7's download has finished, so nothing is fetching it.
    assert!(!active_download_for_slot(&http, &arr, 7).await.unwrap());
    // No download names slot 8 at all.
    assert!(!active_download_for_slot(&http, &arr, 8).await.unwrap());
}

#[tokio::test]
async fn slot_of_file_locates_a_show_episode_and_a_movie_copy() {
    let table = json!({
        "titles/owned": { "items": [{ "id": 10, "kind": "show" }, { "id": 20, "kind": "movie" }] },
        "titles/10/episodes": { "episodes": [
            { "slots": [{ "id": 5, "version_id": 100, "state": "in_library", "file_id": 101,
                "file": { "ID": 101, "RelativePath": "Show/Season 1/S01E01.mkv", "State": "gone" } }] }
        ]},
        "titles/20": { "versions": [{ "id": 200, "library_folder_id": 2 }], "slots": [
            { "id": 7, "version_id": 200, "state": "in_library",
              "file": { "ID": 201, "RelativePath": "Movie/Movie.mkv", "State": "present" },
              "active_download_id": null }
        ]}
    });
    let (arr, _log) = holyarr_logged(move |method, path, _body| match (method, path) {
        ("GET", "/api/v1/titles/owned") => table.get("titles/owned").cloned(),
        ("GET", "/api/v1/titles/10/episodes") => table.get("titles/10/episodes").cloned(),
        ("GET", "/api/v1/titles/20") => table.get("titles/20").cloned(),
        _ => None,
    })
    .await;
    let http = reqwest::Client::new();
    let episode = slot_of_file(&http, &arr, 101)
        .await
        .unwrap()
        .expect("the episode");
    assert_eq!(
        (
            episode.title_id,
            episode.kind.as_str(),
            episode.slot_id,
            episode.slot_state.as_str()
        ),
        (10, "show", 5, "in_library")
    );
    assert_eq!(episode.file_id, 101);
    assert_eq!(episode.relative_path, "Show/Season 1/S01E01.mkv");
    assert_eq!(episode.file_state, "gone");
    let movie = slot_of_file(&http, &arr, 201)
        .await
        .unwrap()
        .expect("the movie");
    assert_eq!(
        (movie.title_id, movie.kind.as_str(), movie.slot_id),
        (20, "movie", 7)
    );
    assert_eq!(movie.file_id, 201);
    // A file no owned slot references is not found.
    assert!(slot_of_file(&http, &arr, 999).await.unwrap().is_none());
}

/// A show whose one episode slot (id 5) holds file 101, gone from disk: the record
/// reads `missing`, the state HolyArrs' hand search trusts to re-acquire.
fn gone_episode_table() -> Value {
    json!({
        "titles/owned": { "items": [{ "id": 10, "kind": "show" }] },
        "titles/10/episodes": { "episodes": [
            { "slots": [{ "id": 5, "version_id": 100, "state": "in_library", "file_id": 101,
                "file": { "ID": 101, "RelativePath": "Show/Season 1/S01E01.mkv", "State": "missing" } }] }
        ]}
    })
}

/// One episode slot (id 5) holding file `file_id`, its record reading `state`.
fn episode_slots(state: &str) -> Value {
    json!({ "episodes": [{ "slots": [{ "id": 5, "version_id": 100,
        "state": "in_library", "file_id": 101,
        "file": { "ID": 101, "RelativePath": "Show/Season 1/S01E01.mkv", "State": state } }] }] })
}

fn show_server(
    table: Value,
    downloads: Value,
) -> impl Fn(&str, &str, &str) -> Option<Value> + Clone + Send + Sync + 'static {
    move |method, path, _body| match (method, path) {
        ("GET", "/api/v1/titles/owned") => table.get("titles/owned").cloned(),
        ("GET", "/api/v1/titles/10/episodes") => table.get("titles/10/episodes").cloned(),
        ("GET", "/api/v1/downloads") => Some(downloads.clone()),
        ("POST", "/api/v1/releases/9/turn-down") => Some(json!({ "id": 9 })),
        ("POST", "/api/v1/titles/10/rescan") => Some(json!({ "job_id": 3 })),
        ("POST", "/api/v1/titles/10/search") => Some(json!({ "job_ids": [7] })),
        _ => None,
    }
}

#[tokio::test]
async fn owner_of_file_locates_holyarr_media_by_its_slot() {
    let table = gone_episode_table();
    let downloads = json!({ "downloads": [] });
    let (arr, _log) = holyarr_logged(show_server(table, downloads)).await;
    let owner = owner_of_file(&reqwest::Client::new(), &arr, 101)
        .await
        .unwrap()
        .expect("the owner");
    // A show's media is addressed by its slot; the title stands in for the series.
    let (kind, ids) = owner.searches();
    assert_eq!(kind, "episode");
    assert_eq!(ids, &[5][..]);
    // The slot still holds the (gone) file we recorded, so it is not replaced yet.
    assert!(owner.holds_file());
    assert!(!owner.replaced());
}

#[tokio::test]
async fn replace_turns_down_the_release_and_hand_searches_the_gone_slot() {
    let table = gone_episode_table();
    // The download that fetched the broken file carries our job id and release 9.
    let downloads = json!({ "downloads": [
        { "ID": 1, "ExternalID": "job", "ReleaseID": 9, "State": "finished", "SlotIDs": [5] }
    ]});
    let (arr, log) = holyarr_logged(show_server(table, downloads)).await;
    let http = reqwest::Client::new();
    let owner = owner_of_file(&http, &arr, 101).await.unwrap().unwrap();
    let mut resume = None;
    // No wait: the hand search is the whole finish, there is no Arr search to wait on.
    let result = replace(
        &http,
        &arr,
        Some("job"),
        &owner,
        Duration::from_secs(0),
        &mut resume,
    )
    .await
    .unwrap();
    assert_eq!(result, Requested::Asked);
    assert_eq!(resume, None);
    assert_eq!(
        calls(&log),
        [
            // owner_of_file locates the slot.
            "GET /api/v1/titles/owned",
            "GET /api/v1/titles/10/episodes",
            // underway: the slot is not moving and no download is fetching it.
            "GET /api/v1/downloads",
            // plan: the download for the job names release 9 to turn down.
            "GET /api/v1/downloads",
            // blocklist: turn the release down.
            "POST /api/v1/releases/9/turn-down",
            // finish: rescan first — HolyArrs flips its file record only then — the
            // poll sees the record missing, and only then does the hand search go.
            "POST /api/v1/titles/10/rescan",
            "GET /api/v1/titles/10/episodes",
            "POST /api/v1/titles/10/search",
        ]
    );
    // The blocklist turned the release down with a reason, and the hand search chose.
    let logged = bodies(&log);
    let turn: Value = serde_json::from_str(&logged[4]).unwrap();
    assert!(turn["reason"].is_string() && !turn["reason"].as_str().unwrap().is_empty());
    let search: Value = serde_json::from_str(&logged[7]).unwrap();
    assert_eq!(search, json!({ "slot_id": 5, "choose": true }));
}

#[tokio::test]
async fn replace_asks_for_nothing_when_the_slot_is_already_moving() {
    let mut table = gone_episode_table();
    // The slot is already downloading a replacement.
    table["titles/10/episodes"]["episodes"][0]["slots"][0]["state"] = json!("downloading");
    let downloads = json!({ "downloads": [] });
    let (arr, log) = holyarr_logged(show_server(table, downloads)).await;
    let http = reqwest::Client::new();
    let owner = owner_of_file(&http, &arr, 101).await.unwrap().unwrap();
    let mut resume = None;
    let result = replace(
        &http,
        &arr,
        Some("job"),
        &owner,
        Duration::from_secs(0),
        &mut resume,
    )
    .await
    .unwrap();
    assert_eq!(result, Requested::Underway);
    // Only the locate reads happen; the slot moving means nothing is asked.
    assert_eq!(
        calls(&log),
        ["GET /api/v1/titles/owned", "GET /api/v1/titles/10/episodes"]
    );
}

/// The rescan wait re-reads the record until it flips: the rescan goes first, the
/// first poll after it still reads present, the second reads missing, and the wait
/// returns — the record having been read twice.
#[tokio::test]
async fn rescan_wait_re_reads_until_the_record_flips() {
    let polls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&polls);
    let (arr, log) = holyarr_logged(move |method, path, _body| match (method, path) {
        ("POST", "/api/v1/titles/10/rescan") => Some(json!({ "job_id": 3 })),
        ("GET", "/api/v1/titles/10/episodes") => {
            let state = if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                "present"
            } else {
                "missing"
            };
            Some(episode_slots(state))
        }
        _ => None,
    })
    .await;
    let wait = RescanWait {
        timeout: Duration::from_secs(5),
        poll: Duration::from_millis(10),
    };
    rescan_and_wait_missing(&reqwest::Client::new(), &arr, 10, 5, "show", wait)
        .await
        .unwrap();
    let logged = calls(&log);
    // The rescan went before the first read; the record was read twice.
    assert_eq!(logged[0], "POST /api/v1/titles/10/rescan");
    assert_eq!(polls.load(Ordering::SeqCst), 2);
    assert_eq!(logged.iter().filter(|c| c.starts_with("GET")).count(), 2);
}

/// A record that never flips ends the wait with a transient error naming what it
/// last read: the search that trusts the record would no-op, so it is not sent —
/// nothing but the rescan and the re-reads reaches the Arr.
#[tokio::test]
async fn rescan_wait_gives_up_while_the_record_reads_present() {
    let (arr, log) = holyarr_logged(|method, path, _body| match (method, path) {
        ("POST", "/api/v1/titles/10/rescan") => Some(json!({ "job_id": 3 })),
        ("GET", "/api/v1/titles/10/episodes") => Some(episode_slots("present")),
        _ => None,
    })
    .await;
    let wait = RescanWait {
        timeout: Duration::from_millis(150),
        poll: Duration::from_millis(10),
    };
    let error = rescan_and_wait_missing(&reqwest::Client::new(), &arr, 10, 5, "show", wait)
        .await
        .unwrap_err();
    assert!(
        error.is_transient(),
        "the rescan may simply have been slow: {error}"
    );
    assert!(
        matches!(&error, Error::RescanTimeout(state) if state == "present"),
        "{error}"
    );
    // No search was posted: the wait ran out before one would go.
    assert!(!calls(&log).iter().any(|call| call.contains("/search")));
}

/// A movie's slot file reads from its title view, not its episode list: the wait
/// re-reads `titles/{id}` the same way a show's episode list is re-read.
#[tokio::test]
async fn rescan_wait_reads_a_movies_record_from_its_title_view() {
    let polls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&polls);
    let (arr, _log) = holyarr_logged(move |method, path, _body| match (method, path) {
        ("POST", "/api/v1/titles/20/rescan") => Some(json!({ "job_id": 3 })),
        ("GET", "/api/v1/titles/20") => {
            let state = if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                "present"
            } else {
                "missing"
            };
            Some(
                json!({ "versions": [], "slots": [{ "id": 7, "version_id": 200,
                "state": "in_library",
                "file": { "ID": 201, "RelativePath": "Movie/Movie.mkv", "State": state } }] }),
            )
        }
        _ => None,
    })
    .await;
    let wait = RescanWait {
        timeout: Duration::from_secs(5),
        poll: Duration::from_millis(10),
    };
    rescan_and_wait_missing(&reqwest::Client::new(), &arr, 20, 7, "movie", wait)
        .await
        .unwrap();
    assert_eq!(polls.load(Ordering::SeqCst), 2);
}

/// A fake HolyArrs whose `/imports` endpoint gives the newest `limit` imports
/// (ids `1..=total`, all `done`), like HolyArrs' `ORDER BY id DESC LIMIT ?`; a
/// missing limit falls back to 20, like the endpoint.
async fn imports_server(total: i64) -> Arr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handler = move |req: Request| async move {
        let limit = req
            .uri()
            .query()
            .and_then(|query| query.split_once('='))
            .filter(|(key, _)| *key == "limit")
            .and_then(|(_, value)| value.parse().ok())
            .unwrap_or(20);
        let start = total.saturating_sub(limit.max(0)).max(0);
        let imports: Vec<Value> = ((start + 1)..=total)
            .map(|id| json!({ "ID": id, "State": "done" }))
            .collect();
        Json(json!({ "imports": imports })).into_response()
    };
    let app = axum::Router::new().fallback(handler);
    tokio::spawn(async move { axum::serve(listener, app).await });
    Arr {
        id: uuid::Uuid::nil(),
        name: "holyarr".to_owned(),
        profile: Profile::HolyArr,
        url,
        api_key: "k".to_owned(),
    }
}

#[tokio::test]
async fn a_burst_beyond_the_old_page_is_read_whole() {
    // The old 100-row window hid the oldest 50 of a 150-import burst; the
    // conversion reads the widest window the endpoint gives.
    let arr = imports_server(150).await;
    let http = reqwest::Client::new();
    let imports = imports(&http, &arr, 500).await.unwrap();
    assert_eq!(imports.len(), 150);
    // Every import above a mid-burst cursor is in the read, so the conversion
    // adopts all of them, not just a newest page.
    let cursor = 50;
    let hidden: Vec<i64> = (1..=150)
        .filter(|id| *id > cursor)
        .filter(|id| !imports.iter().any(|import| import.id == *id))
        .collect();
    assert!(hidden.is_empty(), "imports the read hid: {hidden:?}");
    assert!(window_complete(cursor, 500, &imports));
}

#[tokio::test]
async fn a_truncated_window_is_flagged_so_the_cursor_cannot_jump_it() {
    // 600 imports behind a 500-row window: ids 1..=100 hide below it.
    let arr = imports_server(600).await;
    let http = reqwest::Client::new();
    let window = imports(&http, &arr, 500).await.unwrap();
    assert_eq!(window.len(), 500);
    assert_eq!(window.iter().map(|import| import.id).min(), Some(101));
    // The window reaches above a cursor of 50: older unconverted imports may
    // hide below, so the cursor must not move past them.
    assert!(!window_complete(50, 500, &window));
    // A cursor inside the window proves nothing unconverted hides below it.
    assert!(window_complete(550, 500, &window));
}

#[test]
fn plan_steps_carry_the_slots_they_filled() {
    // The live shape: PascalCase top-level keys, snake_case plan keys.
    let body = r#"{"ID":2798,"DownloadID":2614,"FromPath":"/data/remote/completed-symlinks/tv",
        "Kind":"episodes","State":"done",
        "Plan":[
            {"source_file":"/d/tv/A/a.mkv","target_slot_ids":[102,101],
             "target_path":"/data/TV Shows/Show/Season 1/S01E01.mkv","method":"hardlink"}
        ],
        "Result":[{"source_file":"/d/tv/A/a.mkv","outcome":"placed"}]}"#;
    let import: Import = serde_json::from_str(body).unwrap();
    assert_eq!(import.plan[0].target_slot_ids, vec![102, 101]);
    // Older records carry no field; it defaults to empty.
    let body = r#"{"ID":1,"Plan":[{"source_file":"/d/tv/A/a.mkv",
        "target_path":"/data/TV Shows/Show/Season 1/S01E01.mkv","method":"move"}]}"#;
    let import: Import = serde_json::from_str(body).unwrap();
    assert_eq!(import.plan[0].target_slot_ids, Vec::<i64>::new());
}

#[test]
fn import_media_names_the_slots_an_episodes_import_placed() {
    let body = r#"{"ID":2798,"Kind":"episodes","State":"partly_done",
        "Plan":[
            {"source_file":"/d/tv/A/a.mkv","target_slot_ids":[102,101],
             "target_path":"/data/TV Shows/Show/Season 1/S01E01.mkv","method":"hardlink"},
            {"source_file":"/d/tv/A/b.mkv","target_slot_ids":[104],
             "target_path":"/data/TV Shows/Show/Season 1/S01E02.mkv","method":"refuse"},
            {"source_file":"/d/tv/A/c.mkv","target_slot_ids":[105],
             "target_path":"","method":"hardlink"},
            {"source_file":"/d/tv/A/d.mkv","target_slot_ids":[101,103],
             "target_path":"/data/TV Shows/Show/Season 1/S01E03.mkv","method":"copy"}
        ],
        "Result":[
            {"source_file":"/d/tv/A/a.mkv","outcome":"placed"},
            {"source_file":"/d/tv/A/b.mkv","outcome":"refused"},
            {"source_file":"/d/tv/A/d.mkv","outcome":"placed"}
        ]}"#;
    let import: Import = serde_json::from_str(body).unwrap();
    // Only the placed steps contribute; the union is deduped and sorted.
    assert_eq!(
        import_media(&import),
        Some(("episode", vec![101, 102, 103]))
    );
}

#[test]
fn import_media_covers_nothing_beyond_an_episodes_import_with_slots() {
    let with_slots = |kind: &str| {
        serde_json::from_str::<Import>(&format!(
            r#"{{"ID":1,"Kind":"{kind}","State":"done",
                "Plan":[{{"source_file":"/d/tv/A/a.mkv","target_slot_ids":[101],
                  "target_path":"/data/TV Shows/Show/Season 1/S01E01.mkv","method":"hardlink"}}],
                "Result":[{{"source_file":"/d/tv/A/a.mkv","outcome":"placed"}}]}}"#
        ))
        .unwrap()
    };
    // Movies charge the title id while imports name only slot ids: never linked.
    assert_eq!(import_media(&with_slots("movies")), None);
    // An unknown kind carries no media we can name.
    assert_eq!(import_media(&with_slots("albums")), None);
    // Placed steps with no slot ids name nothing.
    let import: Import = serde_json::from_str(
        r#"{"ID":1,"Kind":"episodes","State":"done",
            "Plan":[{"source_file":"/d/tv/A/a.mkv",
              "target_path":"/data/TV Shows/Show/Season 1/S01E01.mkv","method":"hardlink"}],
            "Result":[{"source_file":"/d/tv/A/a.mkv","outcome":"placed"}]}"#,
    )
    .unwrap();
    assert_eq!(import_media(&import), None);
}

/// HolyArrs writes `null` for a plan or result an import never produced — a failed
/// import has none. `#[serde(default)]` covers only an absent field, so the null has
/// to read as empty rather than fail the record.
#[test]
fn a_null_plan_or_result_reads_as_empty() {
    let bare: Import =
        serde_json::from_str(r#"{"ID":7,"State":"failed","Plan":null,"Result":null}"#).unwrap();
    assert!(bare.plan.is_empty(), "a null plan reads as empty");
    assert!(bare.result.is_empty(), "a null result reads as empty");

    let planned: Import = serde_json::from_str(
        r#"{"ID":8,"State":"done",
            "Plan":[{"source_file":"/from/a.mkv","target_path":"/to/a.mkv","method":"move","target_slot_ids":null}],
            "Result":[{"source_file":"/from/a.mkv","outcome":"placed"}]}"#,
    )
    .unwrap();
    assert_eq!(planned.plan.len(), 1, "a present plan still decodes");
    assert_eq!(planned.plan[0].method, "move");
    assert!(
        planned.plan[0].target_slot_ids.is_empty(),
        "a null slot list reads as empty"
    );
    assert_eq!(planned.result.len(), 1);
}

/// The same null one level up: the endpoint's page keeps every import beside it, where
/// one null record previously failed the whole read.
#[tokio::test]
async fn an_import_with_a_null_plan_does_not_discard_the_page() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handler = move |_req: Request| async move {
        Json(json!({ "imports": [
            { "ID": 2, "State": "failed", "Plan": null, "Result": null },
            { "ID": 1, "State": "done", "Plan": [], "Result": [] },
        ]}))
        .into_response()
    };
    let app = axum::Router::new().fallback(handler);
    tokio::spawn(async move { axum::serve(listener, app).await });
    let arr = Arr {
        id: uuid::Uuid::nil(),
        name: "holyarr".to_owned(),
        profile: Profile::HolyArr,
        url,
        api_key: "k".to_owned(),
    };
    let http = reqwest::Client::new();
    let read = imports(&http, &arr, 500).await.unwrap();
    assert_eq!(read.len(), 2, "a null plan must not discard the page");
    let failed = read
        .iter()
        .find(|i| i.id == 2)
        .expect("the null-plan import is in the read");
    assert!(failed.plan.is_empty());
}
