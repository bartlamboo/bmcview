//! The only place that names concrete drivers (DECISIONS D-011).
//! Adding a BMC type: add the crate under `drivers/`, a feature in this
//! crate's Cargo.toml and one line below.
//!
//! Order is probe order. It matters: an iDRAC answers 401 on every unknown
//! `/api/...` path, which looks like an AMI BMC to the AMI probe, so the more
//! specific drivers come first (carlo `bmc_flavors.FLAVORS`). The generic
//! Redfish driver claims every Redfish service, and nearly every BMC has
//! one, so it is the last.

use std::sync::Arc;

use bmcview_driver_api::Registry;

pub fn registry() -> Registry {
    let mut r = Registry::new();
    #[cfg(feature = "supermicro-aten")]
    r.register(Arc::new(bmcview_driver_supermicro_aten::Plugin));
    #[cfg(feature = "dell-idrac8")]
    r.register(Arc::new(bmcview_driver_dell_idrac8::Plugin));
    #[cfg(feature = "dell-idrac")]
    r.register(Arc::new(bmcview_driver_dell_idrac::Plugin));
    #[cfg(feature = "ami-megarac")]
    r.register(Arc::new(bmcview_driver_ami_megarac::Plugin));
    // Keep this the last line: it matches any Redfish service.
    #[cfg(feature = "generic-redfish")]
    r.register(Arc::new(bmcview_driver_generic_redfish::Plugin));
    r
}

#[cfg(test)]
mod tests {
    #[test]
    fn default_build_has_five_distinct_drivers() {
        let r = super::registry();
        let mut ids: Vec<_> = r.iter().map(|d| d.descriptor().id).collect();
        assert_eq!(ids.len(), 5);
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 5);
    }

    /// A card shows the icon in place of the type's name, so two types
    /// with one icon could not be told apart.
    #[test]
    fn every_driver_has_an_icon_of_its_own() {
        let r = super::registry();
        let icons: Vec<_> = r
            .iter()
            .map(|d| {
                let desc = d.descriptor();
                desc.icon
                    .unwrap_or_else(|| panic!("{} has no icon", desc.id))
            })
            .collect();
        for (i, a) in icons.iter().enumerate() {
            for b in &icons[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    /// The generic driver answers "mine" to every Redfish service, the other
    /// drivers' BMCs included; anywhere but last it would shadow them.
    #[test]
    fn the_generic_driver_is_probed_last() {
        let r = super::registry();
        let ids: Vec<_> = r.iter().map(|d| d.descriptor().id).collect();
        assert_eq!(ids.last(), Some(&"redfish"), "{ids:?}");
        assert_eq!(ids.iter().filter(|id| **id == "redfish").count(), 1);
    }
}
