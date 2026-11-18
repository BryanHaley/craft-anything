//! Pictures from any server that speaks OpenAI's image API (`POST <base>/images/generations`):
//! OpenAI itself, a LiteLLM or other gateway, or a server on this computer (LocalAI, a
//! Stable Diffusion front end). The person adds each one in Settings (an address, a model and what
//! a picture costs there), so one provider serves many servers: each picture model carries its
//! server's address, and each has its own key (`image:<model id>`), which a local server may not need.

use super::fal::{agent, base64_decode, download};
use super::{AssetProvider, AssetRequest, Generated, Shape};
use craft_anything_evidence::{ErrorCode, ToolError};
use serde_json::{Value, json};
use std::time::Duration;

/// How long a picture may take when the person set no limit: a server that queues work (a shared
/// computer busy with other jobs) may hold a request for hours before answering.
pub const USUAL_WAIT_SECS: u64 = 200 * 60;

/// The provider id picture models from Settings name.
pub const ID: &str = "openai-images";

/// The stored key of the person's image API `model_id`.
pub fn key_slot(model_id: &str) -> String {
    format!("image:{model_id}")
}

/// The sizes asked for when the person set none: the ones OpenAI's GPT image models take.
fn usual_size(shape: Shape) -> &'static str {
    match shape {
        Shape::Square => "1024x1024",
        Shape::Wide => "1536x1024",
        Shape::Tall => "1024x1536",
    }
}

/// Where pictures are asked for: the address as given when it already names the operation, else
/// `<base>/images/generations`.
pub fn generations_url(base: &str) -> String {
    let base = base.trim().trim_end_matches('/');
    if base.ends_with("/images/generations") { base.to_string() } else { format!("{base}/images/generations") }
}

/// An OpenAI-compatible image API, as an [`AssetProvider`].
pub struct OpenAiImages;

impl AssetProvider for OpenAiImages {
    fn id(&self) -> &'static str {
        ID
    }

    fn name(&self) -> &'static str {
        "your image API"
    }

    fn key_slot(&self, req: &AssetRequest) -> String {
        match req {
            AssetRequest::Image { model, .. } => key_slot(&model.id),
            AssetRequest::Model3d { model, .. } => key_slot(&model.id),
        }
    }

    fn needs_key(&self) -> bool {
        false
    }

    fn generate(&self, key: &str, req: &AssetRequest) -> Result<Generated, ToolError> {
        let AssetRequest::Image { model, prompt, shape } = *req else {
            return Err(ToolError::new(ErrorCode::FeatureMissing, "An image API makes pictures, not 3D models."));
        };
        if model.base_url.trim().is_empty() {
            return Err(ToolError::new(ErrorCode::BadSettings, format!("The image API \"{}\" has no address.", model.name))
                .with_remediation("Add its address (like https://api.openai.com/v1) in Settings → Builds → Picture model."));
        }
        let size = Some(model.size_for(shape)).filter(|s| !s.is_empty()).unwrap_or(usual_size(shape));
        // No `response_format`: GPT image models refuse it and always answer in base64; others
        // answer with an address, which is downloaded.
        let mut body = json!({"prompt": prompt, "n": 1, "size": size});
        if !model.endpoint.trim().is_empty() {
            body["model"] = json!(model.endpoint.trim());
        }
        let wait = Duration::from_secs(if model.timeout_secs == 0 { USUAL_WAIT_SECS } else { model.timeout_secs });
        let v = post(&generations_url(&model.base_url), key.trim(), &model.name, &body, wait)?;
        let first = v.pointer("/data/0").ok_or_else(|| unexpected(&model.name, &v))?;
        if let Some(b64) = first.get("b64_json").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            let bytes = base64_decode(b64)?;
            // Kept as a data: URI, so a 3D model can be made from it without a web address.
            let url = format!("data:{};base64,{}", media_type(&bytes), b64.trim());
            return Ok(Generated { bytes, url, cost_usd: req.listed_cost() });
        }
        let url = first.get("url").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| unexpected(&model.name, &v))?.to_string();
        Ok(Generated { bytes: download(&url)?, url, cost_usd: req.listed_cost() })
    }
}

fn media_type(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"\xFF\xD8") {
        "image/jpeg"
    } else if bytes.get(8..12) == Some(b"WEBP") {
        "image/webp"
    } else {
        "image/png"
    }
}

fn post(url: &str, key: &str, name: &str, body: &Value, wait: Duration) -> Result<Value, ToolError> {
    let mut request = agent(wait).post(url).header("Content-Type", "application/json");
    if !key.is_empty() {
        request = request.header("Authorization", &format!("Bearer {key}"));
    }
    let resp = request.send(body.to_string()).map_err(|e| {
        ToolError::new(ErrorCode::EngineMissing, format!("Couldn't reach {name} at {url}: {e}"))
            .with_remediation("Check its address in Settings → Builds → Picture model, and that the server is running.")
    })?;
    let status = resp.status().as_u16();
    let text = resp.into_body().read_to_string().unwrap_or_default();
    // The server's own words, which say what it refused and why.
    let said = || {
        serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v.pointer("/error/message").or_else(|| v.get("error")).or_else(|| v.get("detail")).and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| text.chars().take(300).collect())
    };
    match status {
        200..=299 => serde_json::from_str(&text).map_err(|e| ToolError::new(ErrorCode::GarbledOutput, format!("{name} sent an unreadable answer: {e}"))),
        401 | 403 => Err(ToolError::new(ErrorCode::BadSettings, format!("{name} didn't accept the key: {}", said()))
            .with_remediation("Check its key in Settings → Builds → Picture model.")),
        402 => Err(ToolError::new(ErrorCode::OverLimit, format!("The {name} account is out of credit: {}", said()))),
        429 => Err(ToolError::new(ErrorCode::OverLimit, format!("{name} is busy or out of credit: {}", said()))
            .with_remediation("Wait a moment, or check the account's credit, then try again.")),
        400 => Err(ToolError::new(ErrorCode::ProgramFailed, format!("{name} refused the picture: {}", said()))
            .with_remediation("Describe it differently, or check the model name and sizes in Settings.")),
        404 => Err(ToolError::new(ErrorCode::BadSettings, format!("{name} has no image API at {url} (404): {}", said()))
            .with_remediation("Check its address: usually the part before /images/generations, like https://api.openai.com/v1.")),
        _ => Err(ToolError::new(ErrorCode::EngineMissing, format!("{name} answered {status}: {}", said()))),
    }
}

fn unexpected(name: &str, v: &Value) -> ToolError {
    ToolError::new(ErrorCode::GarbledOutput, format!("{name} didn't return a picture."))
        .with_details(json!({"answer": v.to_string().chars().take(500).collect::<String>()}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::{AssetProviders, ImageModel, SizeBy};
    use craft_anything_platform::sync::Mutex;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;

    /// A local server that reads each whole request, records it, and answers in turn.
    fn serve(answers: Vec<(u16, String)>) -> (String, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for (status, body) in answers {
                let (mut stream, _) = l.accept().unwrap();
                let mut r = BufReader::new(stream.try_clone().unwrap());
                let mut head = String::new();
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    r.read_line(&mut line).unwrap();
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    head.push_str(&line);
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut req_body = vec![0; len];
                r.read_exact(&mut req_body).unwrap();
                s2.lock().unwrap().push(format!("{head}{}", String::from_utf8_lossy(&req_body)));
                write!(stream, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    .unwrap();
            }
        });
        (base, seen)
    }

    fn model(base_url: &str) -> ImageModel {
        ImageModel {
            id: "mine".into(),
            provider: ID.into(),
            name: "My images".into(),
            endpoint: "gpt-image-1".into(),
            usd_per_megapixel: 0.0,
            usd_per_image: 0.04,
            size_by: SizeBy::default(),
            licence: String::new(),
            base_url: base_url.into(),
            sizes: Default::default(),
            timeout_secs: 0,
        }
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[test]
    fn a_picture_in_base64_with_a_bearer_key_and_the_usual_size() {
        let (base, seen) = serve(vec![(200, json!({"created": 1, "data": [{"b64_json": b64(b"\x89PNG fake")}]}).to_string())]);
        let m = model(&format!("{base}/v1/"));
        let req = AssetRequest::Image { model: &m, prompt: "a wooden crate", shape: Shape::Wide };
        let p = OpenAiImages;
        assert_eq!(p.key_slot(&req), "image:mine");
        let g = p.generate(" sk-test ", &req).unwrap();
        assert_eq!((g.bytes.as_slice(), g.cost_usd), (&b"\x89PNG fake"[..], 0.04));
        assert!(g.url.starts_with("data:image/png;base64,"), "{}", g.url);
        let seen = seen.lock().unwrap();
        assert!(seen[0].starts_with("POST /v1/images/generations "), "{}", seen[0]);
        assert!(seen[0].to_ascii_lowercase().contains("authorization: bearer sk-test"), "{}", seen[0]);
        assert!(seen[0].contains("\"model\":\"gpt-image-1\"") && seen[0].contains("\"size\":\"1536x1024\""), "{}", seen[0]);
        assert!(!seen[0].contains("response_format"), "GPT image models refuse it: {}", seen[0]);
    }

    #[test]
    fn a_local_server_without_a_key_answering_with_an_address() {
        let (base, seen) = serve(vec![(200, json!({"data": [{"url": format!("data:image/png;base64,{}", b64(b"pic"))}]}).to_string())]);
        let mut m = model(&format!("{base}/v1/images/generations"));
        m.sizes = [String::new(), "1792x1024".into(), String::new()];
        m.endpoint = String::new();
        let g = OpenAiImages.generate("", &AssetRequest::Image { model: &m, prompt: "a sky", shape: Shape::Wide }).unwrap();
        assert_eq!(g.bytes, b"pic");
        let seen = seen.lock().unwrap();
        assert!(seen[0].starts_with("POST /v1/images/generations "), "the address as given: {}", seen[0]);
        assert!(!seen[0].to_ascii_lowercase().contains("authorization"), "no key, no header: {}", seen[0]);
        assert!(seen[0].contains("\"size\":\"1792x1024\"") && !seen[0].contains("\"model\""), "{}", seen[0]);
    }

    #[test]
    fn refusals_carry_the_servers_words() {
        let (base, _) = serve(vec![
            (401, json!({"error": {"message": "Incorrect API key"}}).to_string()),
            (400, json!({"error": {"message": "Your request was rejected by the safety system"}}).to_string()),
            (404, "not here".into()),
            (200, json!({"data": []}).to_string()),
        ]);
        let m = model(&base);
        let make = || OpenAiImages.generate("k", &AssetRequest::Image { model: &m, prompt: "x", shape: Shape::Square });
        let e = make().unwrap_err();
        assert_eq!(e.code, ErrorCode::BadSettings);
        assert!(e.message.contains("Incorrect API key"), "{}", e.message);
        assert!(make().unwrap_err().message.contains("safety system"));
        assert!(make().unwrap_err().remediation.unwrap_or_default().contains("/images/generations"));
        assert_eq!(make().unwrap_err().code, ErrorCode::GarbledOutput);
        // No address and a 3D model request are refused before anything is sent.
        assert_eq!(
            OpenAiImages.generate("k", &AssetRequest::Image { model: &model(" "), prompt: "x", shape: Shape::Square }).unwrap_err().code,
            ErrorCode::BadSettings
        );
        let tripo = crate::assets::Catalogue::fallback().model_3d(None).unwrap().clone();
        assert!(OpenAiImages.generate("k", &AssetRequest::Model3d { model: &tripo, image_url: "", textured: true, faces: 100 }).is_err());
    }

    #[test]
    fn addresses_and_the_registry() {
        assert_eq!(generations_url("https://api.openai.com/v1/"), "https://api.openai.com/v1/images/generations");
        assert_eq!(generations_url("http://localhost:8080/v1/images/generations"), "http://localhost:8080/v1/images/generations");
        let p = AssetProviders::built_in().get(ID).unwrap();
        assert!(!p.needs_key());
        assert!(AssetProviders::built_in().get("fal").unwrap().needs_key());
        assert_eq!(media_type(b"\xFF\xD8\xFF"), "image/jpeg");
    }
}
