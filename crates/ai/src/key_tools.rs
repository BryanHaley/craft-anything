//! Asset providers' keys (fal.ai today) for generated game assets as tools, so they can be set up
//! without the app. Each provider has its own key, in the system keychain (or the private key
//! file); a key is never returned, and the journal redacts `api_key` like every secret-named field.

use crate::AiHub;
use craft_anything_engine::EngineRef;
use craft_anything_engine::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_engines::assets::{AssetProvider, AssetProviders, fal, openai_images};
use craft_anything_evidence::{ErrorCode, ToolError};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

pub fn specs() -> Vec<ToolSpec> {
    let spec = |id, title, summary, beginner, effects, input_schema, run| ToolSpec {
        id,
        title,
        summary,
        beginner,
        toolset: Toolset::Setup,
        effects,
        requires: Requires::Nothing,
        input_schema,
        run,
    };
    vec![
        spec(
            "assets_key_status",
            "Is an asset key set up?",
            "Whether each asset provider (fal.ai today) has a key for generated pictures and 3D models, stored or in its environment variable. `stored` answers for `provider` (default fal). Keys themselves are never shown.",
            "Shows whether generated art is set up.",
            Effects::READ_ONLY,
            schema_of::<ProviderParams>,
            assets_key_status,
        ),
        spec(
            "assets_key_set",
            "Save an asset key",
            "Store an asset provider's key (`provider`, default fal) for generated pictures and 3D models in the system keychain (or the private key file). It's never shown again or written to logs.",
            "Saves your key for generated art.",
            Effects::WRITES_FILESYSTEM,
            schema_of::<SetParams>,
            assets_key_set,
        ),
        spec(
            "assets_key_remove",
            "Remove an asset key",
            "Remove an asset provider's stored key (`provider`, default fal).",
            "Removes your key for generated art.",
            Effects::WRITES_FILESYSTEM,
            schema_of::<ProviderParams>,
            assets_key_remove,
        ),
    ]
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderParams {
    /// The asset provider's id (default `fal`), or `image:<id>` for an image API added in Settings
    /// (`assets.image_apis`).
    #[serde(default)]
    pub provider: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetParams {
    /// The provider's key.
    pub api_key: String,
    /// The asset provider's id (default `fal`), or `image:<id>` for an image API added in Settings.
    #[serde(default)]
    pub provider: Option<String>,
}

/// The session's asset providers (a fork's or a test's, else the built-in ones).
fn providers(ctx: &Ctx<'_>) -> AssetProviders {
    ctx.session.ext.get::<AssetProviders>().map(|p| p.as_ref().clone()).unwrap_or_default()
}

/// Whose key a call is about: a provider's own, or one of the person's image APIs.
struct Slot {
    /// Where the key is kept (`fal`, `image:<id>`).
    id: String,
    name: String,
}

/// A provider with one key of its own (the image API provider keeps one per server instead).
fn own_key(p: &Arc<dyn AssetProvider>) -> bool {
    p.id() != openai_images::ID
}

/// The key `id` names (default fal): a provider with one key, or `image:<id>` for one of the
/// person's image APIs in Settings. Refused when there's no such thing.
fn slot(ctx: &Ctx<'_>, id: Option<&str>) -> Result<Slot, ToolError> {
    let all = providers(ctx);
    let id = id.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(fal::ID);
    let apis = &ctx.session.settings.assets.image_apis;
    if let Some(api) = id.strip_prefix("image:").and_then(|api| apis.iter().find(|a| a.id == api)) {
        return Ok(Slot { id: id.to_string(), name: api.to_model().name });
    }
    match all.get(id).filter(own_key) {
        Some(p) => Ok(Slot { id: p.id().to_string(), name: p.name().to_string() }),
        None => {
            let known: Vec<String> = all
                .ids()
                .into_iter()
                .filter(|id| all.get(id).is_some_and(|p| own_key(&p)))
                .map(str::to_string)
                .chain(apis.iter().map(|a| openai_images::key_slot(&a.id)))
                .collect();
            Err(ToolError::invalid(format!("There's no asset provider called {id:?}.")).with_remediation(format!("Use one of: {}.", known.join(", "))))
        }
    }
}

fn hub(ctx: &Ctx<'_>) -> Result<AiHub, ToolError> {
    let engine = ctx
        .session
        .ext
        .get::<EngineRef>()
        .and_then(|r| r.0.upgrade())
        .ok_or_else(|| ToolError::new(ErrorCode::FeatureMissing, "Keys aren't available in this engine."))?;
    Ok(AiHub::new(engine))
}

fn assets_key_status(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ProviderParams = parse_params(params)?;
    let asked = slot(ctx, p.provider.as_deref())?;
    let (hub, all) = (hub(ctx)?, providers(ctx));
    let stored = |id: &str| if all.get(id).is_some() { hub.has_asset_key(&all, id) } else { hub.has_stored_asset_key(id) };
    let mut each: Vec<Value> = all
        .ids()
        .into_iter()
        .filter_map(|id| all.get(id))
        .filter(own_key)
        .map(|p| json!({"provider": p.id(), "name": p.name(), "stored": stored(p.id())}))
        .collect();
    for api in &ctx.session.settings.assets.image_apis {
        let id = openai_images::key_slot(&api.id);
        each.push(json!({"provider": id, "name": api.to_model().name, "stored": stored(&id)}));
    }
    Ok(ToolOutput::Value(json!({"provider": asked.id, "stored": stored(&asked.id), "providers": each})))
}

fn assets_key_set(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: SetParams = parse_params(params)?;
    let to = slot(ctx, p.provider.as_deref())?;
    let key = p.api_key.trim();
    if key.is_empty() || key.len() > 512 || key.chars().any(char::is_whitespace) {
        return Err(ToolError::invalid(format!("That doesn't look like a {} key.", to.name)).with_remediation("Copy the key from the provider's dashboard."));
    }
    let hub = hub(ctx)?;
    let stored_in = hub.set_asset_key(&to.id, key)?;
    crate::keys::refresh_loaded(ctx.session, &hub.engine, &hub.keys);
    Ok(ToolOutput::Value(json!({"provider": to.id, "stored": true, "stored_in": stored_in})))
}

fn assets_key_remove(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ProviderParams = parse_params(params)?;
    let from = slot(ctx, p.provider.as_deref())?;
    let hub = hub(ctx)?;
    hub.remove_asset_key(&from.id)?;
    crate::keys::refresh_loaded(ctx.session, &hub.engine, &hub.keys);
    Ok(ToolOutput::Value(json!({"provider": from.id, "stored": false})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use craft_anything_engine::{CallOptions, Caller, Engine};

    // Nothing here stores or reads a real key (tests never touch the machine's keychain).
    #[test]
    fn a_key_that_doesnt_look_like_one_is_refused_before_anything_is_stored() {
        let e = Engine::shared(craft_anything_engine::testing::session(), specs());
        for bad in ["", "has a space", &"x".repeat(600)] {
            let err = e.call("assets_key_set", json!({"api_key": bad}), CallOptions::new(Caller::Cli)).unwrap_err();
            assert_eq!(err.code, ErrorCode::BadInput, "{bad:?}");
        }
        assert!(craft_anything_engine::journal::bounded(&json!({"api_key": "fal-secret"})).to_string().contains("(redacted)"));
        // The image API provider keeps a key per server, so it has none of its own; an image API
        // that isn't in Settings has none either.
        for p in ["openai-images", "image:nope"] {
            let err = e.call("assets_key_status", json!({"provider": p}), CallOptions::new(Caller::Cli)).unwrap_err();
            assert_eq!(err.code, ErrorCode::BadInput, "{p}");
        }
        // A provider that doesn't exist is refused before the keychain is touched.
        let set = json!({"api_key": "k-1", "provider": "nope"});
        let other = json!({"provider": "nope"});
        for (id, params) in [("assets_key_set", &set), ("assets_key_status", &other), ("assets_key_remove", &other)] {
            let err = e.call(id, params.clone(), CallOptions::new(Caller::Cli)).unwrap_err();
            assert!(err.message.contains("no asset provider called \"nope\"") && err.remediation.unwrap_or_default().contains("fal"), "{id}");
        }
    }
}
