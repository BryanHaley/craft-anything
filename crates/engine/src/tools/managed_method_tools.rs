//! Calling a .NET method with chosen inputs (`crate::managed_run`): a Unity game's
//! `Assembly-CSharp.dll`, any .NET program, or a rebuild compiled from ILSpy's C#. High accuracy
//! mode takes routine cases from it (`how: "ran"`), and its check runs them on the rebuild.

use super::native_common::{params_json, spec};
use super::static_input::{self, builder};
use crate::managed_run::{self, MethodCall};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Confidence, Limitation, ToolError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;

/// Seconds a run may take unless asked for more, and the most (the first run also builds the helper).
pub const TIMEOUT_S: u64 = 120;
pub const MAX_TIMEOUT_S: u64 = 900;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        "managed_method_run",
        "Run .NET methods with chosen inputs",
        "Call methods of a .NET assembly (path, or the active target) with chosen arguments and record what each returns: a Unity game's Assembly-CSharp.dll, any .NET program or library, or a rebuild compiled from ILSpy's C#. Each call names type (`Namespace.Type`), method, args as JSON (structs as objects: {\"x\": 1, \"y\": 2}), and for an instance method the fields to set on an instance made without its constructor; statics sets static fields first; parameters picks an overload. Returns each call's return value, out/ref values and the instance's fields after, or the exception it threw. Assemblies it needs are looked for beside it and in search (a Unity game's *_Data/Managed). Methods that call into Unity's native engine throw. For high accuracy mode's routine cases (how: ran). Needs the .NET SDK; the first run builds a small helper.",
        "Run one part of a .NET program or Unity game on its own, with inputs you choose, to see what it gives back.",
        Toolset::Managed,
        Effects::EXECUTES_FOREIGN_CODE.union(Effects::LAUNCHES_PROCESS).union(Effects::CARRIES_TARGET_CONTENT),
        Requires::Nothing,
        schema_of::<RunParams>,
        managed_method_run,
    )]
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunParams {
    /// The assembly (an absolute path); the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// More folders to look for the assemblies it needs in (absolute).
    #[serde(default)]
    pub search: Vec<String>,
    /// The calls, run in order in one process (500 at most).
    pub calls: Vec<MethodCall>,
    /// The most seconds the whole run may take (120 unless set; 900 at most).
    #[serde(default)]
    pub timeout_s: Option<u64>,
}

fn managed_method_run(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RunParams = parse_params(params)?;
    if p.calls.is_empty() {
        return Err(ToolError::invalid("calls is empty: name at least one method to call."));
    }
    let (assembly, subject) = match &p.path {
        Some(path) => {
            let i = static_input::load_path(path, static_input::DEFAULT_MAX_BYTES)?;
            (i.path, i.subject)
        }
        None => {
            let t = &ctx.session.active().map_err(|e| e.with_remediation("Open the assembly first, or pass path."))?.target;
            (t.path.clone(), t.subject())
        }
    };
    let search: Vec<PathBuf> = p.search.iter().map(PathBuf::from).collect();
    if let Some(bad) = search.iter().find(|s| !s.is_absolute()) {
        return Err(ToolError::invalid(format!("search folders must be absolute paths, not {}", bad.display())));
    }
    let store = ctx.session.settings.engine_store_dir();
    let cancel = ctx.cancel.clone();
    let timeout = Duration::from_secs(p.timeout_s.unwrap_or(TIMEOUT_S).clamp(1, MAX_TIMEOUT_S));
    let results = managed_run::run(&store, &assembly, &search, &p.calls, timeout, move || cancel.is_cancelled())?;
    let calls: Vec<Value> = p
        .calls
        .iter()
        .zip(&results)
        .map(|(c, r)| {
            let mut v = json!({"type": c.type_name, "method": c.method, "args": c.args});
            if let (Some(o), Some(r)) = (v.as_object_mut(), r.as_object()) {
                o.extend(r.iter().map(|(k, x)| (k.clone(), x.clone())));
            }
            v
        })
        .collect();
    let failed = results.iter().filter(|r| r.get("error").is_some()).count();
    let threw = results.iter().filter(|r| r.get("threw").is_some()).count();
    let summary = format!(
        "Called {} method(s) in {}: {} returned, {threw} threw, {failed} couldn't be called.",
        results.len(),
        assembly.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
        results.len().saturating_sub(failed + threw)
    );
    let e = builder(ctx, "managed_method_run", subject, params_json(&p))
        .result(json!({"assembly": assembly, "calls": calls}))
        .summary(summary)
        .confidence(if failed == 0 { Confidence::Observed } else { Confidence::Inferred })
        .target_content(true)
        .limitation(Limitation::new(
            "reflection",
            "Called by reflection on the .NET runtime this computer has, outside the program: what its constructors, Unity's engine and other threads would have set up isn't there unless set in fields or statics.",
        ));
    Ok(ToolOutput::evidence(e.build()?))
}

#[cfg(test)]
mod tests {
    use crate::{CallOptions, Caller, Consent, Engine};
    use serde_json::{Value, json};

    fn err(e: &Engine, params: Value) -> String {
        let mut o = CallOptions::new(Caller::Mcp);
        o.consent = Consent::Granted;
        e.call("managed_method_run", params, o).err().map(|e| e.message).unwrap_or_default()
    }

    /// Bad calls are refused before the SDK is looked for, so this runs on any machine.
    #[test]
    fn calls_are_checked_before_anything_runs() {
        let e = Engine::new(crate::testing::session());
        e.session().settings.deep_mode = true;
        assert!(err(&e, json!({"calls": []})).contains("calls is empty"));
        assert!(err(&e, json!({"path": "relative.dll", "calls": [{"type": "T", "method": "M"}]})).contains("absolute"));
    }
}
