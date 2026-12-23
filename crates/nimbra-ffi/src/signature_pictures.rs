//! Pictures in signatures (a logo, mostly), as the Mac adds them
//! (`nimbra_core::signature_pictures`): chosen from the device, prepared once, kept in the
//! engine's data folder and sent inside each message, never linked from a server. A
//! signature's HTML points to one as `<img src="nimbra-sig:…">`, which `signature_picture_html`
//! writes; `update_signature` keeps it, and every message sent or saved carries it. None of
//! these go to the network.

use nimbra_core::settings::{PicturePlacement, PictureSize, SignaturePicture};
use nimbra_core::signature_pictures::{self, PictureError};

use crate::error::{NimbraError, Result};

/// A picture kept for signatures (`add_signature_picture`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct KeptSignaturePicture {
    /// Its name (the SHA-256 of its bytes).
    pub id: String,
    /// What a signature's `<img src>` is for it (`nimbra-sig:` and its id).
    pub src: String,
    /// Its size in pixels, as kept (at most 600 × 192).
    pub width: u32,
    pub height: u32,
}

/// Where a signature's picture goes beside its text (`signature_picture_html`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SignaturePicturePlacement {
    /// To the left of the text, centred on it.
    Beside,
    /// On a line of its own above the text.
    Above,
}

/// How tall a signature's picture is shown: 40, 64 or 96 points, never taller than the
/// picture itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SignaturePictureSize {
    Small,
    Medium,
    Large,
}

fn refused(error: PictureError) -> NimbraError {
    match error {
        PictureError::NotSaved => NimbraError::Failed {
            message: error.to_string(),
        },
        _ => NimbraError::invalid(error.to_string()),
    }
}

/// Prepares a picture the user chose for a signature (PNG, JPEG, GIF or WebP, up to 10 MB)
/// and keeps it: turned upright, made small enough for a signature and written again as
/// PNG or JPEG of at most 100 KB, which also leaves out what else the file carried (where
/// and when a photo was taken). Refused (`invalid`, with words to show) when it is too
/// large, not a picture, or too detailed to fit; `failed` when it could not be kept. The
/// same picture is kept once. Disk.
#[uniffi::export]
pub fn add_signature_picture(bytes: Vec<u8>) -> Result<KeptSignaturePicture> {
    if bytes.len() > signature_pictures::MAX_INPUT {
        return Err(refused(PictureError::TooLarge));
    }
    let kept = signature_pictures::add(&bytes).map_err(refused)?;
    Ok(KeptSignaturePicture {
        src: signature_pictures::src(&kept.id),
        id: kept.id,
        width: kept.width,
        height: kept.height,
    })
}

/// A signature's HTML (`text_html`, may be empty) with a kept picture put in where
/// `placement` says, at `size`, described by `alt` (for those who cannot see it, and for
/// the text part of a message): what to hand `update_signature`. The text as it is when
/// `picture` is not a kept one. Memory only.
#[uniffi::export]
pub fn signature_picture_html(
    text_html: String,
    picture: KeptSignaturePicture,
    alt: String,
    placement: SignaturePicturePlacement,
    size: SignaturePictureSize,
) -> String {
    let picture = SignaturePicture {
        id: picture.id,
        width: picture.width,
        height: picture.height,
        alt,
        placement: match placement {
            SignaturePicturePlacement::Beside => PicturePlacement::Beside,
            SignaturePicturePlacement::Above => PicturePlacement::Above,
        },
        size: match size {
            SignaturePictureSize::Small => PictureSize::Small,
            SignaturePictureSize::Medium => PictureSize::Medium,
            SignaturePictureSize::Large => PictureSize::Large,
        },
    };
    nimbra_core::signature::inline_picture(&text_html, &picture)
}

/// The kept picture a signature's `<img src>` points to (`nimbra-sig:…`), as a `data:`
/// address for a web view or an image view; `None` when it is not one, or is no longer
/// kept. Disk.
#[uniffi::export]
pub fn signature_picture_data_uri(src: String) -> Option<String> {
    signature_pictures::data_uri(&src)
}

/// A signature's HTML as a web view shows it: each kept picture as a `data:` image, and one
/// no longer kept left out. Show it, never save it (save the HTML with `nimbra-sig:`). Disk.
#[uniffi::export]
pub fn signature_html_shown(html: String) -> String {
    signature_pictures::embed(&html).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_picture_that_is_none_is_refused_with_words_to_show() {
        // The engine's own folders, never the Mac app's.
        crate::engine::tests::engine();
        assert!(matches!(
            add_signature_picture(b"not a picture".to_vec()),
            Err(NimbraError::Invalid { .. })
        ));
        assert!(matches!(
            add_signature_picture(vec![0; signature_pictures::MAX_INPUT + 1]),
            Err(NimbraError::Invalid { .. })
        ));
        assert_eq!(
            signature_picture_data_uri("https://example.com/a.png".into()),
            None
        );
    }

    #[test]
    fn a_picture_is_placed_above_or_beside_the_text() {
        let picture = KeptSignaturePicture {
            id: "a".repeat(64),
            src: format!("nimbra-sig:{}", "a".repeat(64)),
            width: 200,
            height: 100,
        };
        let above = signature_picture_html(
            "<p>Ana</p>".into(),
            picture.clone(),
            "Logo".into(),
            SignaturePicturePlacement::Above,
            SignaturePictureSize::Small,
        );
        assert!(above.contains(&picture.src), "{above}");
        assert!(above.contains("Ana"));
        assert!(above.find(&picture.src) < above.find("Ana"));
        let not_kept = KeptSignaturePicture {
            id: "nope".into(),
            ..picture
        };
        assert_eq!(
            signature_picture_html(
                "<p>Ana</p>".into(),
                not_kept,
                String::new(),
                SignaturePicturePlacement::Beside,
                SignaturePictureSize::Medium,
            ),
            "<p>Ana</p>"
        );
    }
}
