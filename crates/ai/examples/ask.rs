//! Ask a configured backend one thing, to try a prompt out:
//! `ask BACKEND CONVERSATION.json ANSWER.txt`, with `{"system": "...", "max_tokens": 12000,
//! "messages": ["asked", "answered", "asked"]}`. Never run in CI.

use craft_anything_ai::model::{Block, Msg, Speaker, Stop, TurnRequest};
use craft_anything_ai::{AiHub, Effort};
use craft_anything_engine::settings::Settings;
use craft_anything_engine::{Engine, Session};
use std::error::Error;
use std::sync::Arc;
use std::time::Instant;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [backend, asked, answer] = &args[..] else { return Err("ask BACKEND CONVERSATION.json ANSWER.txt".into()) };
    let asked: serde_json::Value = serde_json::from_slice(&std::fs::read(asked)?)?;
    let hub = AiHub::new(Arc::new(Engine::new(Session::new(Settings::load()))));
    let entry = hub.config().get(backend).cloned().ok_or("no such backend")?;
    let mut slot = hub.build_model(&entry)?;
    let messages: Vec<Msg> = asked["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m.as_str())
        .enumerate()
        .map(|(i, text)| Msg { role: if i % 2 == 0 { Speaker::User } else { Speaker::Assistant }, blocks: vec![Block::Text { text: text.into() }] })
        .collect();
    let request = TurnRequest {
        system: asked["system"].as_str().unwrap_or_default(),
        messages: &messages,
        tools: &[],
        effort: slot.effort.unwrap_or(Effort::Medium),
        max_tokens: asked["max_tokens"].as_u64().and_then(|n| u32::try_from(n).ok()).unwrap_or(12_000),
        reasoning: serde_json::from_value(asked["effort"].clone()).ok(),
    };
    let from = Instant::now();
    let r = slot.model.turn(&request, &mut |_| {}, &Stop::default())?;
    std::fs::write(answer, r.message.text())?;
    println!("{:.0}s {:?} {:?}", from.elapsed().as_secs_f64(), r.stop, r.usage);
    Ok(())
}
