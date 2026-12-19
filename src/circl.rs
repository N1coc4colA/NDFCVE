use anyhow::{anyhow, Result};
use serde_json::Value;
use std::time::Duration;

const CIRCL_URL: &str = "https://cve.circl.lu/api/cve/";
const USER_AGENT: &str = "NDFCVE-proxy/1.0 (+https://example.com)";

pub async fn fetch(cve: &str) -> Result<(u16, Value)> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(USER_AGENT)
        .build()?;

    let url = format!("{CIRCL_URL}{cve}");
    let resp = client.get(&url).send().await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;

    let parsed: Value = serde_json::from_str(&text)
        .map_err(|e| anyhow!("invalid upstream response: {e}"))?;

    Ok((status, parsed))
}
