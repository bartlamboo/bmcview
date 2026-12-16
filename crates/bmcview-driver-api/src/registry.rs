use std::sync::Arc;

use crate::Driver;

/// The set of drivers a build contains, in probe order.
#[derive(Clone, Default)]
pub struct Registry {
    drivers: Vec<Arc<dyn Driver>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a driver. Panics on a duplicate id: that is a build mistake and
    /// must not survive to a release.
    pub fn register(&mut self, driver: Arc<dyn Driver>) {
        let id = driver.descriptor().id;
        assert!(self.get(id).is_none(), "driver id {id:?} registered twice");
        self.drivers.push(driver);
    }

    pub fn get(&self, id: &str) -> Option<&Arc<dyn Driver>> {
        self.drivers.iter().find(|d| d.descriptor().id == id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<dyn Driver>> {
        self.drivers.iter()
    }

    pub fn len(&self) -> usize {
        self.drivers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.drivers.is_empty()
    }
}
