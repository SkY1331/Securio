//! Réglages propres à WebView2 : la visionneuse n'offre aucun enregistrement du
//! contenu déchiffré (l'export passe toujours par Securio, avec un avertissement).
//!
//! Refuser les téléchargements ne suffit pas : WebView2 crée quand même un fichier
//! temporaire en clair avant de l'effacer. Les commandes sont donc retirées.

use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2Settings7, ICoreWebView2_11, ICoreWebView2_25,
    COREWEBVIEW2_PDF_TOOLBAR_ITEMS_SAVE, COREWEBVIEW2_PDF_TOOLBAR_ITEMS_SAVE_AS,
};
use webview2_com::{take_pwstr, ContextMenuRequestedEventHandler, SaveAsUIShowingEventHandler};
use windows_core::{Interface, Result, PWSTR};

pub fn forbid_saving(webview: &tauri::webview::PlatformWebview) -> Result<()> {
    // SAFETY : appels COM sur le fil de l'interface, avec des objets fournis par Tauri.
    unsafe {
        let core = webview.controller().CoreWebView2()?;
        // Boutons « Enregistrer » du lecteur PDF
        core.Settings()?
            .cast::<ICoreWebView2Settings7>()?
            .SetHiddenPdfToolbarItems(
                COREWEBVIEW2_PDF_TOOLBAR_ITEMS_SAVE | COREWEBVIEW2_PDF_TOOLBAR_ITEMS_SAVE_AS,
            )?;
        let mut token = 0;
        // « Enregistrer… » du menu contextuel (page, image, PDF)
        core.cast::<ICoreWebView2_11>()?.add_ContextMenuRequested(
            &ContextMenuRequestedEventHandler::create(Box::new(|_, args| {
                let Some(args) = args else { return Ok(()) };
                let items = args.MenuItems()?;
                let mut count = 0;
                items.Count(&mut count)?;
                for i in (0..count).rev() {
                    let mut name = PWSTR::null();
                    items.GetValueAtIndex(i)?.Name(&mut name)?;
                    let name = take_pwstr(name);
                    if name.starts_with("save") {
                        items.RemoveValueAtIndex(i)?;
                    }
                }
                Ok(())
            })),
            &mut token,
        )?;
        // « Enregistrer sous » (Ctrl+S)
        core.cast::<ICoreWebView2_25>()?.add_SaveAsUIShowing(
            &SaveAsUIShowingEventHandler::create(Box::new(|_, args| match args {
                Some(args) => args.SetCancel(true),
                None => Ok(()),
            })),
            &mut token,
        )
    }
}
