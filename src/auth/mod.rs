mod oauth;
mod refresh;
mod token;

use std::sync::Mutex;

pub use oauth::authenticate;
pub use refresh::{start_auto_refresh, startup_token, try_refresh_token};
pub use token::{Token, config_dir, take_save_warning};
use token::load_token;

/// How the latest login is going, until the UI shows it: `Err` for a failure.
static LOGIN_NOTICE: Mutex<Option<Result<String, String>>> = Mutex::new(None);

pub fn set_login_notice(notice: Result<String, String>) {
    *LOGIN_NOTICE.lock().unwrap_or_else(|e| e.into_inner()) = Some(notice);
}

pub fn take_login_notice() -> Option<Result<String, String>> {
    LOGIN_NOTICE.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Cloudflare Worker that holds the SoundCloud client secret (source in `worker/`). It adds the
/// secret to the two token requests and forwards them to SoundCloud; nothing else goes through it.
/// Override at build time with `SCTUI_AUTH_RELAY` to test against a local `wrangler dev`.
const AUTH_RELAY: &str = match option_env!("SCTUI_AUTH_RELAY") {
    Some(url) => url,
    None => "https://sctui.w-murphy.com",
};

/// POST form `params` to the relay and persist the returned token (which is returned
/// whether or not it could be written, see `Token::save`). Sends an explicit User-Agent
/// because the zone's Cloudflare WAF rejects some generic client signatures (error 1010).
fn relay_post(path: &str, params: &[(&str, &str)]) -> anyhow::Result<Token> {
    let token = reqwest::blocking::Client::builder()
        .user_agent(concat!("sctui/", env!("CARGO_PKG_VERSION")))
        .build()?
        .post(format!("{AUTH_RELAY}{path}"))
        .form(params)
        .send()?
        .error_for_status()?
        .json::<Token>()?;
    Ok(token.save())
}
