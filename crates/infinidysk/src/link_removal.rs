//! The library-link removal health repair does before re-searching media whose
//! re-search re-acquires only a file that is gone from disk: the item's library link
//! goes first — the same invariant dead-links keeps, so the Arr never deletes a real
//! file at that path.

use std::io;
use std::sync::Arc;

use infinidysk_db::Item;
use infinidysk_health::LinkRemoval;
use tracing::{info, warn};

const TARGET: &str = module_path!();

/// What the hook reaches once the app has loaded: the library converter (the pointer
/// walk) and the settings store (the library folders). Both are wired at startup and
/// load a moment later; a repair in that window finds neither and retries.
#[derive(Default)]
pub struct Hook {
    loaded: tokio::sync::RwLock<Loaded>,
}

#[derive(Default)]
struct Loaded {
    library: Option<Arc<crate::library::Library>>,
    config: Option<Arc<tokio::sync::RwLock<crate::config::ConfigStore>>>,
}

impl Hook {
    /// Hands the converter and the settings to the hook, once they are loaded.
    pub async fn set(
        &self,
        library: Arc<crate::library::Library>,
        config: Arc<tokio::sync::RwLock<crate::config::ConfigStore>>,
    ) {
        *self.loaded.write().await = Loaded {
            library: Some(library),
            config: Some(config),
        };
    }

    /// The closure the health crate injects. The hook outlives the borrow, so it clones
    /// itself into it.
    pub fn remover(self: &Arc<Self>) -> infinidysk_health::LinkRemover {
        let hook = Arc::clone(self);
        Arc::new(move |item: &Item| {
            // The future outlives the call, so it owns its item.
            let (hook, item) = (Arc::clone(&hook), item.clone());
            Box::pin(async move { hook.remove(&item).await })
        })
    }

    // ponytail: the walk reads every library folder, the one dead-links runs; a repair
    // is rare and bounded, so a per-item pointer index would not pay for itself yet.
    async fn remove(&self, item: &Item) -> LinkRemoval {
        let loaded = self.loaded.read().await;
        let (Some(library), Some(config)) = (loaded.library.clone(), loaded.config.clone()) else {
            // Startup finishes in a moment; the repair retries the removal.
            return LinkRemoval::Failed("the library converter has not loaded yet".to_owned());
        };
        drop(loaded);
        let settings = config.read().await.settings().clone();
        // Every pointer the library holds for the item goes, symlink and STRM alike.
        // The symlink is the HolyArrs trigger — it tracks the file at that path, and a
        // gone file is what its re-search re-acquires. A STRM in a library folder is
        // the same trigger: HolyArrs lists a `.strm` like a video (its importer counts
        // `.strm` as a video extension), so an item exposed that way re-acquires only
        // when that file goes too. The download itself stays until the replacement is
        // linked — the item is hidden meanwhile, and the library conversion writes the
        // pointers again when the replacement imports — so taking the pointers away is
        // the repair's, not a loss.
        let links: Vec<_> = match library.pointers(&settings, false).await {
            Ok(links) => links
                .into_iter()
                .filter(|link| link.item == item.id)
                .collect(),
            Err(reason) => return LinkRemoval::Failed(reason),
        };
        if links.is_empty() {
            // The file is already gone from the library view; the re-search still finds
            // it gone.
            return LinkRemoval::NoLink;
        }
        let folders = crate::library::folders(&settings);
        let mut removed = false;
        let mut failed = None;
        for link in &links {
            // The walk and the removal are separate: `unlink` removes only while the
            // path still holds the pointer it was found with.
            let outcome = tokio::task::spawn_blocking({
                let (link, folders) = (link.clone(), folders.clone());
                move || crate::library::unlink(&link, &folders)
            })
            .await
            .map_err(io::Error::other);
            match outcome {
                Ok(Ok(true)) => {
                    info!(target: TARGET, path = %link.path.display(), "removed a library link before a re-search");
                    removed = true;
                }
                // Gone or replaced since the walk: already no link.
                Ok(Ok(false)) => {}
                Ok(Err(error)) | Err(error) => {
                    warn!(target: TARGET, path = %link.path.display(), reason = %error, "could not remove a library link before a re-search");
                    if failed.is_none() {
                        failed = Some(error.to_string());
                    }
                }
            }
        }
        match failed {
            // A link that stays means the re-search would find the file present and do
            // nothing, so the repair retries the removal instead.
            Some(reason) => LinkRemoval::Failed(reason),
            None if removed => LinkRemoval::Removed,
            None => LinkRemoval::NoLink,
        }
    }
}
