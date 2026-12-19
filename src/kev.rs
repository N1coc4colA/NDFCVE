use anyhow::{anyhow, Result};
use serde_json::Value;
use std::time::Duration;

const KEV_EXISTS_URL: &str = "https://kevin.gtfkd.com/kev/exists?cve=";
const KEV_DETAILS_URL: &str = "https://kevin.gtfkd.com/kev/";
const USER_AGENT: &str = "NDFCVE-proxy/1.0 (+https://example.com)";

async fn get_json(url: &str) -> Result<(u16, Value)> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(USER_AGENT)
        .build()?;

    let resp = client.get(url).send().await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;

    let parsed: Value = serde_json::from_str(&text)
        .map_err(|e| anyhow!("invalid upstream response: {e}"))?;

    Ok((status, parsed))
}

pub async fn fetch_exists(cve: &str) -> Result<(u16, Value)> {
    get_json(&format!("{KEV_EXISTS_URL}{cve}")).await
}

pub async fn fetch_details(cve: &str) -> Result<(u16, Value)> {
    get_json(&format!("{KEV_DETAILS_URL}{cve}")).await
}
