//! What the list is drawn from: the personal entries with the shared catalog
//! underneath, what each BMC last reported about itself, and the prepared
//! search over both. The window keeps one [`Inventory`]; it is rebuilt when
//! the config or the catalog file changes, not per frame.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use bmcview_core::catalog::{self, Catalog, Merged};
use bmcview_core::config::{Bmc, Config, Layout};
use bmcview_core::inventory::{Index, InfoCache, InfoRecord, Query};
use bmcview_core::paths::Paths;
use bmcview_driver_api::SystemInfo;

use super::audit_ui::AuditView;
use super::find::Find;
use super::import_ui::Transfer;
use super::profiles::{ProfilesUi, Prompts};
use super::{MainUi, Section, Sort};
use crate::i18n::tr_args;

/// How often the catalog file is looked at for a change.
const CATALOG_CHECK: Duration = Duration::from_secs(1);

/// With more entries than this the table is shown unless the user picks the
/// cards.
pub(super) const TABLE_ABOVE: usize = 200;

/// What a catalog file looked like when it was last read.
#[derive(Clone, PartialEq, Eq)]
struct Stamp {
    path: String,
    /// `None` = there was no such file.
    file: Option<(Option<SystemTime>, u64)>,
}

impl Stamp {
    fn of(path: &str) -> Self {
        let file = std::fs::metadata(Path::new(path))
            .ok()
            .map(|m| (m.modified().ok(), m.len()));
        Self {
            path: path.to_owned(),
            file,
        }
    }
}

/// Everything the list on screen depends on.
#[derive(Clone, PartialEq, Eq)]
struct ViewKey {
    generation: u64,
    query: Query,
    favourites: bool,
    by_host: bool,
    type_filter: String,
    focus: Option<String>,
}

pub(super) struct Inventory {
    cache: InfoCache,
    /// What each BMC last reported, by id.
    pub info: HashMap<String, InfoRecord>,
    catalog: Catalog,
    stamp: Option<Stamp>,
    /// Why the catalog file is not used.
    pub catalog_error: Option<String>,
    checked: Option<Instant>,
    pub merged: Merged,
    pub by_id: HashMap<String, usize>,
    pub index: Index,
    /// The config changed since `merged` was built.
    pub stale: bool,
    generation: u64,
    view_key: Option<ViewKey>,
    /// The entries to list, as positions in `merged.bmcs()`.
    pub visible: Vec<usize>,
    /// Entries the firmware filter can say nothing about.
    pub unknown: Vec<usize>,
    /// The user chose cards or table in this run.
    pub layout_picked: bool,
    pub find: Find,
    pub profiles: ProfilesUi,
    pub prompts: Prompts,
    pub transfer: Transfer,
    pub audit: AuditView,
    /// The window, for work that reports from another thread.
    pub ctx: Option<eframe::egui::Context>,
}

impl Inventory {
    pub fn new(paths: &Paths, config: &Config, prompts: Prompts) -> Self {
        let cache = InfoCache::new(&paths.inventory_dir());
        let (info, errors) = cache.load_all();
        for e in errors {
            tracing::warn!(error = %e, "an inventory record was not read");
        }
        let merged = catalog::merge(config, &Catalog::default());
        Self {
            cache,
            info,
            catalog: Catalog::default(),
            stamp: None,
            catalog_error: None,
            checked: None,
            index: Index::build(merged.bmcs(), &HashMap::new()),
            by_id: HashMap::new(),
            merged,
            stale: true,
            generation: 0,
            view_key: None,
            visible: Vec::new(),
            unknown: Vec::new(),
            layout_picked: false,
            find: Find::default(),
            profiles: ProfilesUi::default(),
            prompts,
            transfer: Transfer::new(config),
            audit: AuditView::default(),
            ctx: None,
        }
    }

    /// Have the catalog file looked at on the next frame.
    pub fn recheck_catalog(&mut self) {
        self.checked = None;
    }

    /// An entry of the list: a personal one or one of the shared catalog.
    pub fn entry(&self, id: &str) -> Option<&Bmc> {
        self.merged.as_config().get(id)
    }

    /// Read the catalog file again now, changed or not.
    pub fn reread_catalog(&mut self) {
        self.checked = None;
        self.stamp = None;
    }

    /// The first `limit` entries that contain every word of `text`.
    pub fn quick_find(&self, text: &str, limit: usize) -> Vec<&Bmc> {
        let found = self.index.search(&Query::text(text));
        found
            .matches
            .iter()
            .filter_map(|id| self.by_id.get(id))
            .filter_map(|i| self.merged.bmcs().get(*i))
            .take(limit)
            .collect()
    }
}

impl MainUi {
    /// An entry of the list: a personal one or one of the shared catalog.
    pub(super) fn entry(&self, id: &str) -> Option<&Bmc> {
        self.inv.entry(id)
    }

    /// Reads the catalog file when it changed and rebuilds the merged list
    /// and the search index when anything they are made of changed.
    pub(super) fn refresh_inventory(&mut self, ctx: &eframe::egui::Context) {
        if self.inv.ctx.is_none() {
            self.inv.ctx = Some(ctx.clone());
        }
        let path = self
            .config
            .settings
            .catalog
            .clone()
            .filter(|p| !p.trim().is_empty());
        match path {
            None => {
                if self.inv.stamp.is_some() {
                    self.inv.stamp = None;
                    self.inv.catalog = Catalog::default();
                    self.inv.catalog_error = None;
                    self.inv.stale = true;
                }
            }
            Some(path) => {
                let due = self
                    .inv
                    .checked
                    .is_none_or(|at| at.elapsed() >= CATALOG_CHECK)
                    || self.inv.stamp.as_ref().is_none_or(|s| s.path != path);
                if due {
                    self.inv.checked = Some(Instant::now());
                    let stamp = Stamp::of(&path);
                    if self.inv.stamp.as_ref() != Some(&stamp) {
                        // Read only: the app never writes this file.
                        match catalog::load(Path::new(&path)) {
                            Ok(c) => {
                                self.inv.catalog = c;
                                self.inv.catalog_error = None;
                            }
                            Err(e) => {
                                // A rejected file contributes nothing, and
                                // says so; entries of an earlier version of
                                // it are not kept on screen as if current.
                                self.inv.catalog = Catalog::default();
                                self.inv.catalog_error =
                                    Some(tr_args("catalog.not-used", &[("error", &e.to_string())]));
                            }
                        }
                        self.inv.stamp = Some(stamp);
                        self.inv.stale = true;
                    }
                }
                // A change of the file is noticed without any input.
                ctx.request_repaint_after(CATALOG_CHECK);
            }
        }
        if self.inv.stale {
            self.inv.stale = false;
            // What remote sources list is merged like the shared catalog.
            let shared = self.remote.over(&self.config.remotes, &self.inv.catalog);
            self.inv.merged = catalog::merge(&self.config, &shared);
            self.inv.by_id = self
                .inv
                .merged
                .bmcs()
                .iter()
                .enumerate()
                .map(|(i, b)| (b.id.clone(), i))
                .collect();
            self.inv.index = Index::build(self.inv.merged.bmcs(), &self.inv.info);
            self.inv.generation += 1;
        }
    }

    /// Keeps what a BMC just reported, for the columns and the search.
    pub(super) fn remember_info(&mut self, bmc_id: &str, info: &SystemInfo) {
        let record = InfoRecord::from(info);
        if let Err(e) = self.inv.cache.save(bmc_id, &record) {
            tracing::warn!(bmc = %bmc_id, error = %e, "the inventory record was not saved");
        }
        self.inv.info.insert(bmc_id.to_owned(), record);
        self.inv.stale = true;
    }

    pub(super) fn forget_info(&mut self, bmc_id: &str) {
        if let Err(e) = self.inv.cache.remove(bmc_id) {
            tracing::warn!(bmc = %bmc_id, error = %e, "the inventory record was not removed");
        }
        if self.inv.info.remove(bmc_id).is_some() {
            self.inv.stale = true;
        }
    }

    /// Cards or table. A long list starts as a table.
    pub(super) fn layout(&self) -> Layout {
        if !self.inv.layout_picked && self.inv.merged.bmcs().len() > TABLE_ABOVE {
            Layout::List
        } else {
            self.config.settings.layout
        }
    }

    pub(super) fn pick_layout(&mut self, layout: Layout) {
        self.inv.layout_picked = true;
        if self.config.settings.layout != layout {
            self.config.settings.layout = layout;
            self.save_config();
        }
    }

    /// Works out which entries the list shows, when what that depends on
    /// changed since the last frame.
    pub(super) fn update_view(&mut self) {
        let key = ViewKey {
            generation: self.inv.generation,
            query: self.inv.find.query(&self.search),
            favourites: self.section == Section::Favourites,
            by_host: self.sort == Sort::Host,
            type_filter: self.type_filter.clone(),
            focus: self.inv.find.focus.clone(),
        };
        if self.inv.view_key.as_ref() == Some(&key) {
            return;
        }
        let inv = &self.inv;
        let bmcs = inv.merged.bmcs();
        let pick = |ids: &[String]| -> Vec<usize> {
            let mut list: Vec<usize> = ids
                .iter()
                .filter_map(|id| inv.by_id.get(id).copied())
                .filter(|i| {
                    let b = &bmcs[*i];
                    (!key.favourites || b.favourite)
                        && (key.type_filter.is_empty() || b.driver == key.type_filter)
                })
                .collect();
            if key.by_host {
                list.sort_by_cached_key(|i| bmcs[*i].host.to_lowercase());
            } else {
                list.sort_by_cached_key(|i| bmcs[*i].title().to_lowercase());
            }
            list
        };
        let (visible, unknown) = match &key.focus {
            Some(id) => (pick(std::slice::from_ref(id)), Vec::new()),
            None => {
                let found = inv.index.search(&key.query);
                (pick(&found.matches), pick(&found.unknown))
            }
        };
        self.inv.visible = visible;
        self.inv.unknown = unknown;
        self.inv.view_key = Some(key);
    }

    fn ids(&self, list: &[usize]) -> Vec<String> {
        list.iter()
            .filter_map(|i| self.inv.merged.bmcs().get(*i))
            .map(|b| b.id.clone())
            .collect()
    }

    /// The ids of the entries the list shows, in its order.
    #[doc(hidden)]
    pub fn listed(&self) -> Vec<String> {
        self.ids(&self.inv.visible)
    }

    /// The ids of the entries the firmware filter cannot judge.
    #[doc(hidden)]
    pub fn listed_unknown(&self) -> Vec<String> {
        self.ids(&self.inv.unknown)
    }

    /// True for an entry of the shared catalog.
    #[doc(hidden)]
    pub fn is_shared(&self, bmc_id: &str) -> bool {
        self.inv.merged.is_shared(bmc_id)
    }

    /// True while the list is drawn as a table.
    #[doc(hidden)]
    pub fn shows_table(&self) -> bool {
        self.layout() == Layout::List
    }
}
