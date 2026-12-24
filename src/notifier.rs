use crate::pp::{PP, truncate_for_log};
use reqwest::Client;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

const NOTIFY_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Notifier {
    telegram: Option<TelegramNotifier>,
    bark: Option<BarkNotifier>,
    webhook: Option<WebhookNotifier>,
    /// Shown at the front of the summary line, so notifications from several
    /// instances sharing one account can be told apart.
    name: Option<String>,
}

impl Notifier {
    /// A notifier without channels; add configured ones with the `with_*`
    /// methods. With nothing added the notifier simply never sends.
    pub fn new(name: Option<String>) -> Self {
        Self {
            telegram: None,
            bark: None,
            webhook: None,
            name,
        }
    }

    pub fn with_telegram(mut self, notifier: TelegramNotifier) -> Self {
        self.telegram = Some(notifier);
        self
    }

    pub fn with_bark(mut self, notifier: BarkNotifier) -> Self {
        self.bark = Some(notifier);
        self
    }

    pub fn with_webhook(mut self, notifier: WebhookNotifier) -> Self {
        self.webhook = Some(notifier);
        self
    }

    /// Send one notification listing `lines` to every configured channel, or
    /// nothing when there is nothing to report.
    pub async fn send(&self, lines: &[String], ppfmt: &PP) {
        if lines.is_empty() {
            return;
        }

        let title = self.summary();
        let body = lines.join("\n");

        if let Some(telegram) = &self.telegram {
            let text = self.render(lines);
            if let Err(error) = telegram.send_text(&text).await {
                ppfmt.warningf(&format!("Failed to send Telegram notification: {error}"));
            }
        }

        if let Some(bark) = &self.bark {
            // Bark splits the message into a title and a body, so the summary
            // line becomes the title instead of the first body line.
            if let Err(error) = bark.send(&title, &body).await {
                ppfmt.warningf(&format!("Failed to send Bark notification: {error}"));
            }
        }

        if let Some(webhook) = &self.webhook
            && let Err(error) = webhook
                .send(self.name.as_deref(), &title, &body, lines)
                .await
        {
            ppfmt.warningf(&format!("Failed to send Webhook notification: {error}"));
        }
    }

    /// The first line identifies the instance in the notification tray; the
    /// per-target change lines follow. Only content changes are notified.
    fn render(&self, lines: &[String]) -> String {
        format!("{}\n{}", self.summary(), lines.join("\n"))
    }

    fn summary(&self) -> String {
        match &self.name {
            Some(name) => format!("【{name}】IP已更新"),
            None => "IP已更新".to_string(),
        }
    }
}

#[derive(Deserialize)]
struct TelegramResponse {
    ok: Option<bool>,
    description: Option<String>,
}

pub struct TelegramNotifier {
    client: Client,
    api_base: String,
    bot_token: String,
    chat_id: String,
}

impl TelegramNotifier {
    pub fn new(bot_token: &str, chat_id: &str) -> Result<Self, String> {
        Self::with_api_base(bot_token, chat_id, "https://api.telegram.org")
    }

    pub(crate) fn with_api_base(
        bot_token: &str,
        chat_id: &str,
        api_base: &str,
    ) -> Result<Self, String> {
        let client = build_notify_client("Telegram")?;
        Ok(Self {
            client,
            api_base: api_base.trim_end_matches('/').to_string(),
            bot_token: bot_token.to_string(),
            chat_id: chat_id.to_string(),
        })
    }

    async fn send_text(&self, text: &str) -> Result<(), String> {
        let url = format!("{}/bot{}/sendMessage", self.api_base, self.bot_token);
        let response = self
            .client
            .post(url)
            .json(&serde_json::json!({
                "chat_id": self.chat_id,
                "text": text
            }))
            .send()
            .await
            // Strip the URL so bot_token never appears in logs.
            .map_err(|error| error.without_url().to_string())?;

        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        let parsed = serde_json::from_str::<TelegramResponse>(&body).ok();

        if !status.is_success() {
            let detail = parsed
                .and_then(|resp| resp.description)
                .unwrap_or_else(|| summarize_body(&body));
            return Err(format!("HTTP {status}: {detail}"));
        }

        if let Some(resp) = parsed
            && resp.ok == Some(false)
        {
            let detail = resp
                .description
                .unwrap_or_else(|| "API returned ok=false".to_string());
            return Err(detail);
        }

        Ok(())
    }
}

#[derive(Deserialize)]
struct BarkResponse {
    code: Option<i64>,
    message: Option<String>,
}

/// Bark (https://github.com/Finb/Bark) push client, usable against the public
/// server or a self-hosted one.
pub struct BarkNotifier {
    client: Client,
    server: String,
    device_key: String,
    group: Option<String>,
}

impl BarkNotifier {
    /// `server` is the base URL without a trailing slash.
    pub fn new(device_key: &str, server: &str, group: Option<String>) -> Result<Self, String> {
        let client = build_notify_client("Bark")?;
        Ok(Self {
            client,
            server: server.trim_end_matches('/').to_string(),
            device_key: device_key.to_string(),
            group,
        })
    }

    /// Bark has distinct title and body fields, so the summary does not have to
    /// be the first line of one long message as it is for Telegram.
    async fn send(&self, title: &str, body: &str) -> Result<(), String> {
        let url = format!("{}/push", self.server);
        let mut payload = serde_json::json!({
            "device_key": self.device_key,
            "title": title,
            "body": body,
        });
        if let Some(group) = &self.group {
            payload["group"] = serde_json::Value::String(group.clone());
        }

        let response = self
            .client
            .post(url)
            .json(&payload)
            .send()
            .await
            .map_err(|error| error.without_url().to_string())?;

        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        let parsed = serde_json::from_str::<BarkResponse>(&text).ok();

        if !status.is_success() {
            let detail = parsed
                .and_then(|resp| resp.message)
                .unwrap_or_else(|| summarize_body(&text));
            return Err(format!("HTTP {status}: {detail}"));
        }

        if let Some(resp) = parsed
            && let Some(code) = resp.code
            && code != 200
        {
            let detail = resp
                .message
                .unwrap_or_else(|| "API returned error".to_string());
            return Err(format!("code {code}: {detail}"));
        }

        Ok(())
    }
}

#[derive(Serialize)]
struct WebhookPayload<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    title: &'a str,
    message: &'a str,
    lines: &'a [String],
}

/// Generic HTTP JSON webhook client.
pub struct WebhookNotifier {
    client: Client,
    url: String,
    headers: HeaderMap,
}

impl WebhookNotifier {
    pub fn new(url: &str, headers: &BTreeMap<String, String>) -> Result<Self, String> {
        let mut header_map = HeaderMap::new();
        for (key, value) in headers {
            let name = HeaderName::from_bytes(key.as_bytes())
                .map_err(|error| format!("Invalid webhook header name '{key}': {error}"))?;
            let val = HeaderValue::from_str(value)
                .map_err(|error| format!("Invalid webhook header value for '{key}': {error}"))?;
            header_map.insert(name, val);
        }

        let client = build_notify_client("Webhook")?;
        Ok(Self {
            client,
            url: url.to_string(),
            headers: header_map,
        })
    }

    async fn send(
        &self,
        name: Option<&str>,
        title: &str,
        message: &str,
        lines: &[String],
    ) -> Result<(), String> {
        let payload = WebhookPayload {
            name,
            title,
            message,
            lines,
        };
        let response = self
            .client
            .post(&self.url)
            .headers(self.headers.clone())
            .json(&payload)
            .send()
            .await
            .map_err(|error| error.without_url().to_string())?;

        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            return Err(format!("HTTP {status}: {}", summarize_body(&body)));
        }

        Ok(())
    }
}

fn build_notify_client(channel: &str) -> Result<Client, String> {
    let client_builder = Client::builder().timeout(NOTIFY_TIMEOUT);
    #[cfg(test)]
    let client_builder = client_builder.no_proxy();
    client_builder
        .build()
        .map_err(|error| format!("Failed to build {channel} HTTP client: {error}"))
}

fn summarize_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return "empty response body".to_string();
    }
    truncate_for_log(trimmed, 200)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn joins_lines_under_the_summary_header() {
        let notifier = Notifier::new(None);
        assert_eq!(
            notifier.render(&[
                "域名：example.com\n1.2.3.4 -> 5.6.7.8".to_string(),
                "域名：example.net\n1.2.3.4 -> 5.6.7.8".to_string(),
            ]),
            "IP已更新\n域名：example.com\n1.2.3.4 -> 5.6.7.8\n域名：example.net\n1.2.3.4 -> 5.6.7.8"
        );
    }

    #[tokio::test]
    async fn sends_nothing_when_there_are_no_lines() {
        crate::init_crypto();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/bottest-token/sendMessage"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/push"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let notifier = Notifier::new(None)
            .with_telegram(
                TelegramNotifier::with_api_base("test-token", "1", &server.uri()).unwrap(),
            )
            .with_bark(BarkNotifier::new("device-key", &server.uri(), None).unwrap())
            .with_webhook(
                WebhookNotifier::new(&format!("{}/hook", server.uri()), &BTreeMap::new()).unwrap(),
            );
        notifier.send(&[], &PP::new(true)).await;
    }

    #[tokio::test]
    async fn sends_telegram_json() {
        crate::init_crypto();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/bottest-token/sendMessage"))
            .and(body_partial_json(serde_json::json!({
                "chat_id": "-100123",
                "text": "updated example.com"
            })))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let notifier =
            TelegramNotifier::with_api_base("test-token", "-100123", &server.uri()).unwrap();

        assert!(notifier.send_text("updated example.com").await.is_ok());
    }

    #[tokio::test]
    async fn reports_telegram_http_and_api_failures() {
        crate::init_crypto();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/botbad-http/sendMessage"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "ok": false,
                "description": "Bad Request: chat not found"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/botbad-ok/sendMessage"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ok": false,
                "description": "bot was blocked by the user"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err = TelegramNotifier::with_api_base("bad-http", "123", &server.uri())
            .unwrap()
            .send_text("failed")
            .await
            .unwrap_err();
        assert!(err.contains("400"));
        assert!(err.contains("chat not found"));

        let err = TelegramNotifier::with_api_base("bad-ok", "123", &server.uri())
            .unwrap()
            .send_text("failed")
            .await
            .unwrap_err();
        assert!(err.contains("blocked"));
    }

    #[tokio::test]
    async fn prefixes_summary_with_instance_name() {
        crate::init_crypto();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/bottest-token/sendMessage"))
            .and(body_partial_json(serde_json::json!({
                "text": "【home】IP已更新\n域名：example.com\n1.2.3.4 -> 5.6.7.8"
            })))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let notifier = Notifier::new(Some("home".to_string())).with_telegram(
            TelegramNotifier::with_api_base("test-token", "-100123", &server.uri()).unwrap(),
        );

        notifier
            .send(
                &["域名：example.com\n1.2.3.4 -> 5.6.7.8".to_string()],
                &PP::new(true),
            )
            .await;
    }

    #[tokio::test]
    async fn sends_bark_json_and_prefixes_the_title() {
        crate::init_crypto();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/push"))
            .and(body_partial_json(serde_json::json!({
                "device_key": "test-key",
                "title": "【home】IP已更新",
                "body": "域名：example.com\n1.2.3.4 -> 5.6.7.8"
            })))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let notifier = Notifier::new(Some("home".to_string()))
            .with_bark(BarkNotifier::new("test-key", &server.uri(), None).unwrap());

        notifier
            .send(
                &["域名：example.com\n1.2.3.4 -> 5.6.7.8".to_string()],
                &PP::new(true),
            )
            .await;
    }

    #[tokio::test]
    async fn sends_bark_group_when_configured() {
        crate::init_crypto();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/push"))
            .and(body_partial_json(serde_json::json!({
                "device_key": "test-key",
                "group": "ipflare"
            })))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let notifier = Notifier::new(None).with_bark(
            BarkNotifier::new("test-key", &server.uri(), Some("ipflare".to_string())).unwrap(),
        );

        notifier
            .send(&["updated example.com".to_string()], &PP::new(true))
            .await;
    }

    #[tokio::test]
    async fn reports_bark_http_and_api_failures() {
        crate::init_crypto();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/push"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "code": 400,
                "message": "invalid device key"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let err = BarkNotifier::new("test-key", &server.uri(), None)
            .unwrap()
            .send("title", "body")
            .await
            .unwrap_err();
        assert!(err.contains("400"));
        assert!(err.contains("invalid device key"));
    }

    #[tokio::test]
    async fn sends_webhook_json_with_headers() {
        crate::init_crypto();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .and(header("authorization", "Bearer secret-token"))
            .and(body_json(serde_json::json!({
                "name": "home",
                "title": "【home】IP已更新",
                "message": "域名：example.com\n1.2.3.4 -> 5.6.7.8",
                "lines": ["域名：example.com\n1.2.3.4 -> 5.6.7.8"]
            })))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;

        let mut headers = BTreeMap::new();
        headers.insert(
            "Authorization".to_string(),
            "Bearer secret-token".to_string(),
        );
        let notifier = Notifier::new(Some("home".to_string())).with_webhook(
            WebhookNotifier::new(&format!("{}/hook", server.uri()), &headers).unwrap(),
        );

        notifier
            .send(
                &["域名：example.com\n1.2.3.4 -> 5.6.7.8".to_string()],
                &PP::new(true),
            )
            .await;
    }

    #[tokio::test]
    async fn reports_webhook_http_failure() {
        crate::init_crypto();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(502).set_body_string("upstream error"))
            .expect(1)
            .mount(&server)
            .await;

        let webhook =
            WebhookNotifier::new(&format!("{}/hook", server.uri()), &BTreeMap::new()).unwrap();
        let err = webhook
            .send(None, "IP已更新", "msg", &["msg".to_string()])
            .await
            .unwrap_err();
        assert!(err.contains("502"));
        assert!(err.contains("upstream error"));
    }

    #[tokio::test]
    async fn sends_to_every_configured_channel_independently() {
        crate::init_crypto();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/push"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/bottest-token/sendMessage"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/hook"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let notifier = Notifier::new(None)
            .with_bark(BarkNotifier::new("test-key", &server.uri(), None).unwrap())
            .with_telegram(
                TelegramNotifier::with_api_base("test-token", "1", &server.uri()).unwrap(),
            )
            .with_webhook(
                WebhookNotifier::new(&format!("{}/hook", server.uri()), &BTreeMap::new()).unwrap(),
            );

        notifier
            .send(&["updated example.com".to_string()], &PP::new(true))
            .await;
    }

    #[tokio::test]
    async fn trims_trailing_slash_from_the_bark_server() {
        crate::init_crypto();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/push"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let notifier = BarkNotifier::new("test-key", &format!("{}/", server.uri()), None).unwrap();

        assert!(notifier.send("title", "body").await.is_ok());
    }
}
