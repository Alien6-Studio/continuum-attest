//! Published releases, read from GitHub anonymously over HTTPS.

use std::io::Read;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use reqwest::blocking::{Client, Response};

use super::{Release, ReleaseSource, REPOSITORY};

const MAX_LISTING_BYTES: u64 = 16 * 1024 * 1024;
const MAX_COMMIT_BYTES: u64 = 1024;
const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 20;

#[derive(serde::Deserialize)]
struct Listed {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

/// Must be created, used and dropped outside an async runtime, like the
/// blocking client it holds.
pub struct GitHubReleases {
    client: Client,
}

impl GitHubReleases {
    pub fn new() -> Result<Self> {
        let client = Client::builder()
            // Applies to every redirect target too: assets are served from
            // another host than the one that names them.
            .https_only(true)
            .redirect(reqwest::redirect::Policy::limited(5))
            .referer(false)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(300))
            .user_agent(concat!("attest/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("cannot set up HTTPS")?;
        Ok(Self { client })
    }

    fn get(&self, url: &str, accept: &str, what: &str) -> Result<Response> {
        let response = self
            .client
            .get(url)
            .header("Accept", accept)
            .send()
            // A redirect target carries a short-lived credential in its query.
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("cannot download {what} from GitHub"))?;
        let status = response.status();
        if !status.is_success() {
            let hint = match status.as_u16() {
                403 | 429 => " (anonymous request limit reached? try again later)",
                _ => "",
            };
            bail!("GitHub answered {status} for {what}{hint}");
        }
        Ok(response)
    }
}

fn read_bounded(response: Response, limit: u64, what: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    response
        .take(limit + 1)
        .read_to_end(&mut bytes)
        // The source error may quote the URL.
        .map_err(|_| anyhow::anyhow!("the download of {what} was interrupted"))?;
    if bytes.len() as u64 > limit {
        bail!("{what} is larger than {limit} bytes");
    }
    Ok(bytes)
}

impl ReleaseSource for GitHubReleases {
    fn releases(&self) -> Result<Vec<Release>> {
        let what = "the release list";
        let mut releases = Vec::new();
        for page in 1..=MAX_PAGES {
            let url = format!(
                "https://api.github.com/repos/{REPOSITORY}/releases?per_page={PAGE_SIZE}&page={page}"
            );
            let response = self.get(&url, "application/vnd.github+json", what)?;
            let bytes = read_bounded(response, MAX_LISTING_BYTES, what)?;
            let listed: Vec<Listed> =
                serde_json::from_slice(&bytes).context("GitHub's release list is not readable")?;
            let last = listed.len() < PAGE_SIZE;
            releases.extend(listed.into_iter().map(|release| Release {
                tag: release.tag_name,
                draft: release.draft,
                prerelease: release.prerelease,
            }));
            if last {
                return Ok(releases);
            }
        }
        // A partial list could name the wrong latest version.
        bail!("GitHub lists more releases than this command reads");
    }

    fn commit(&self, tag: &str) -> Result<String> {
        let what = format!("the commit of {tag}");
        let url = format!("https://api.github.com/repos/{REPOSITORY}/commits/refs/tags/{tag}");
        // This media type answers with the commit itself, never the object id
        // of an annotated tag.
        let response = self.get(&url, "application/vnd.github.sha", &what)?;
        let bytes = read_bounded(response, MAX_COMMIT_BYTES, &what)?;
        Ok(String::from_utf8_lossy(&bytes).trim().to_string())
    }

    fn asset(&self, tag: &str, name: &str, limit: u64) -> Result<Vec<u8>> {
        let url = format!("https://github.com/{REPOSITORY}/releases/download/{tag}/{name}");
        let response = self.get(&url, "application/octet-stream", name)?;
        read_bounded(response, limit, name)
    }
}
