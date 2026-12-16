//! An ISO mount through Redfish virtual media: the BMC fetches the image
//! itself from a URL the application publishes. `docs/SPEC.md` §3.
//!
//! Nothing here trusts a 2xx: a mount counts once the slot reads back as
//! inserted with our URL, an eject once it reads back as empty.

use std::time::Duration;

use bmcview_driver_api::{
    Credentials, Error, ErrorKind, Media, MediaBackend, MediaRequest, MediaState, Target,
};
use tokio::time::{Instant, sleep};

use crate::redfish::{MediaSlot, Redfish};

/// How long a BMC gets to show an insert or eject it accepted.
const CONFIRM: Duration = Duration::from_secs(10);
const CONFIRM_STEP: Duration = Duration::from_millis(500);
/// How often a held mount is looked at.
const WATCH: Duration = Duration::from_secs(20);

/// Mounts the image (a local file through the publisher, or a remote URL as
/// it is) in the first free CD slot. Media somebody else
/// inserted is never touched.
pub async fn mount(
    target: &Target,
    creds: &Credentials,
    request: MediaRequest,
) -> Result<Media, Error> {
    let rf = Redfish::login(target, creds).await?;
    match insert(&rf, target, &request).await {
        Ok((slot, url, guard)) => Ok(MediaBackend::spawn(move |mut backend| async move {
            backend.set_state(MediaState::Mounted);
            let held = hold(&rf, &slot, &url, &mut backend).await;
            let ejected = match &held {
                // Somebody else changed the slot: it is no longer ours.
                Err(e) if e.kind == ErrorKind::Disconnected => Ok(()),
                _ => eject(&rf, &slot, &url).await,
            };
            rf.logout().await;
            drop(guard);
            held.and(ejected)
        })),
        Err(e) => {
            rf.logout().await;
            Err(e)
        }
    }
}

async fn insert(
    rf: &Redfish,
    target: &Target,
    request: &MediaRequest,
) -> Result<(MediaSlot, String, Box<dyn Send + Sync>), Error> {
    let cd: Vec<MediaSlot> = rf
        .media_slots()
        .await?
        .into_iter()
        .filter(MediaSlot::takes_cd)
        .collect();
    let listed = cd.len();
    let slots: Vec<MediaSlot> = cd
        .into_iter()
        .filter(|s| s.insert_target.is_some())
        .collect();
    if slots.is_empty() && listed > 0 {
        // The slots are there, but not the standard action to fill them
        // (older services only know a vendor-specific one).
        return Err(Error::new(
            ErrorKind::Unsupported,
            "the BMC's virtual CD slots have no Redfish InsertMedia action",
        ));
    }
    if slots.is_empty() {
        return Err(Error::new(
            ErrorKind::DisabledOnBmc,
            "the BMC offers no virtual CD slot (remote media may be switched off)",
        ));
    }
    let Some(slot) = slots.into_iter().find(|s| !s.inserted) else {
        return Err(Error::new(
            ErrorKind::Busy,
            "every virtual CD slot already holds media",
        ));
    };
    // A local file is published for this BMC; a remote URL goes to the BMC
    // exactly as it was given and there is nothing to withdraw afterwards.
    let (url, guard): (String, Box<dyn Send + Sync>) = match request {
        MediaRequest::Local { image, publisher } => {
            let published = publisher.publish(image, &target.host)?;
            (published.url, published.guard)
        }
        MediaRequest::Url(url) => (url.as_str().to_owned(), Box::new(())),
    };
    if let Err(e) = rf.insert_media(&slot, &url).await {
        // A refused insert can still have landed.
        let _ = eject(rf, &slot, &url).await;
        return Err(e);
    }
    let deadline = Instant::now() + CONFIRM;
    loop {
        let now = rf.media_slot(&slot.path).await?;
        if now.inserted && now.image.as_deref() == Some(url.as_str()) {
            return Ok((slot, url, guard));
        }
        if Instant::now() >= deadline {
            let _ = eject(rf, &slot, &url).await;
            return Err(Error::protocol(
                "the BMC accepted the image but does not show it as inserted",
            ));
        }
        sleep(CONFIRM_STEP).await;
    }
}

/// Until the application asks for an eject. An error of kind `Disconnected`
/// means the slot no longer holds our image.
async fn hold(
    rf: &Redfish,
    slot: &MediaSlot,
    url: &str,
    backend: &mut MediaBackend,
) -> Result<(), Error> {
    loop {
        tokio::select! {
            _ = &mut backend.stop => return Ok(()),
            _ = sleep(WATCH) => {}
        }
        // A failed read says nothing about the slot; keep holding.
        if let Ok(now) = rf.media_slot(&slot.path).await
            && !(now.inserted && now.image.as_deref() == Some(url))
        {
            return Err(Error::new(
                ErrorKind::Disconnected,
                "the media was removed on the BMC",
            ));
        }
    }
}

/// Ejects our image and waits until the slot reads back as empty. Leaves the
/// slot alone when it holds something else.
async fn eject(rf: &Redfish, slot: &MediaSlot, url: &str) -> Result<(), Error> {
    let now = rf.media_slot(&slot.path).await?;
    if !now.inserted {
        return Ok(());
    }
    if now.image.as_deref() != Some(url) {
        return Ok(());
    }
    rf.eject_media(&now).await?;
    let deadline = Instant::now() + CONFIRM;
    loop {
        let now = rf.media_slot(&slot.path).await?;
        if !now.inserted {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Error::protocol(
                "the BMC accepted the eject but still shows the media as inserted",
            ));
        }
        sleep(CONFIRM_STEP).await;
    }
}
