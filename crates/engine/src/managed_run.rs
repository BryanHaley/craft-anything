//! Calling methods of a .NET assembly with chosen inputs: a small C# helper (`managed_run/`),
//! built once with the installed .NET SDK into the engine store, loads the assembly and calls each
//! method by reflection. For `managed_method_run`, and for high accuracy mode's routine cases when
//! the original or the rebuild is .NET (a Unity game's `Assembly-CSharp.dll`, ILSpy's C# rebuilt).

use craft_anything_evidence::ToolError;
use craft_anything_platform::process::{Process, nonzero_error};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

const RUNNER_CS: &str = include_str!("managed_run/Runner.cs");
const RUNNER_CSPROJ: &str = include_str!("managed_run/Runner.csproj");
/// Calls in one run, at most.
pub const MAX_CALLS: usize = 500;
const BUILD_LIMIT: Duration = Duration::from_secs(600);

/// One method call: `type` as reflection or ILSpy names it, the method, its arguments as JSON,
/// and for an instance method the fields to set on an instance made without its constructor.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MethodCall {
    /// The type (`Namespace.Type`; a nested one as `Outer+Inner` or `Outer.Inner`).
    #[serde(rename = "type")]
    pub type_name: String,
    pub method: String,
    /// Its arguments, in order, as JSON (numbers, strings, objects for structs: `{"x": 1, "y": 2}`).
    #[serde(default)]
    pub args: Vec<Value>,
    /// For an instance method: fields or properties to set first.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub fields: Map<String, Value>,
    /// Static fields to set first (`Namespace.Type::field`, or `field` on the same type).
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub statics: Map<String, Value>,
    /// The parameter types' full names, when overloads take as many arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Vec<String>>,
}

impl MethodCall {
    /// A routine case's input as a call: an array is the arguments; an object with `args` (and
    /// `fields`, `statics`) says all; anything else is the one argument.
    pub fn for_case(type_name: &str, method: &str, input: &Value) -> MethodCall {
        let base = MethodCall { type_name: type_name.into(), method: method.into(), ..MethodCall::default() };
        match input {
            Value::Array(a) => MethodCall { args: a.clone(), ..base },
            Value::Object(o) if o.contains_key("args") => MethodCall {
                args: o.get("args").and_then(Value::as_array).cloned().unwrap_or_default(),
                fields: o.get("fields").and_then(Value::as_object).cloned().unwrap_or_default(),
                statics: o.get("statics").and_then(Value::as_object).cloned().unwrap_or_default(),
                ..base
            },
            Value::Null => base,
            v => MethodCall { args: vec![v.clone()], ..base },
        }
    }
}

/// What a call gave: `returned` (with `out` and the instance's `fields` after), `threw`, or
/// `error` when it couldn't be called.
pub fn outcome_of(result: &Value) -> Result<Value, String> {
    if let Some(e) = result.get("error").and_then(Value::as_str) {
        return Err(format!("couldn't call it: {e}"));
    }
    if let Some(t) = result.get("threw").and_then(Value::as_str) {
        return Ok(json!({"threw": t}));
    }
    Ok(result.get("returned").cloned().unwrap_or(Value::Null))
}

/// Whether a case's expected output is what a call gave: equal JSON, numbers equal as numbers
/// (a float printed two ways is the same float), and `{"threw": "Type"}` matching an exception
/// of that type.
pub fn same(expected: &Value, got: &Value) -> bool {
    match (expected, got) {
        (Value::Number(a), Value::Number(b)) => match (a.as_f64(), b.as_f64()) {
            (Some(x), Some(y)) => x == y || (x - y).abs() <= 1e-12 * x.abs().max(y.abs()),
            _ => a == b,
        },
        (Value::Object(a), Value::Object(b)) if a.len() == 1 && b.len() == 1 && a.contains_key("threw") => {
            let (Some(want), Some(have)) = (a.get("threw").and_then(Value::as_str), b.get("threw").and_then(Value::as_str)) else { return false };
            have == want || have.starts_with(&format!("{want}:")) || have.split(':').next().is_some_and(|t| t.rsplit('.').next() == Some(want))
        }
        (Value::Object(a), Value::Object(b)) => a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| same(v, w))),
        (Value::Array(a), Value::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y)),
        _ => expected == got,
    }
}

/// The newest .NET SDK's target framework (`net10.0`), from `dotnet --list-sdks`.
pub(crate) fn framework() -> Result<String, ToolError> {
    let out = Process::new("dotnet")
        .args(["--list-sdks"])
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .timeout(Duration::from_secs(60))
        .label("dotnet")
        .run()
        .map_err(no_sdk)?;
    let major = out
        .stdout_text()
        .lines()
        .filter_map(|l| l.split('.').next().and_then(|m| m.trim().parse::<u32>().ok()))
        .filter(|m| *m >= 6)
        .max()
        .ok_or_else(|| no_sdk(ToolError::unavailable("No .NET SDK 6 or later is installed.")))?;
    Ok(format!("net{major}.0"))
}

fn no_sdk(e: ToolError) -> ToolError {
    e.with_remediation("Install the .NET SDK (6 or later) from dot.net; running a .NET method builds a small helper with it.")
}

/// The helper, built once per SDK and helper source into `<store>/dotnet-runner/<hash>/`.
fn runner(store: &Path, cancel: impl Fn() -> bool + Send + Sync + Clone + 'static) -> Result<PathBuf, ToolError> {
    let tfm = framework()?;
    let mut h = Sha256::new();
    h.update(RUNNER_CS.as_bytes());
    h.update(RUNNER_CSPROJ.as_bytes());
    h.update(tfm.as_bytes());
    let hash = hex::encode(h.finalize());
    let dir = store.join("dotnet-runner").join(hash.get(..16).unwrap_or(&hash));
    let dll = dir.join("out").join("Runner.dll");
    if dll.is_file() {
        return Ok(dll);
    }
    let src = dir.join("src");
    std::fs::create_dir_all(&src).map_err(|e| ToolError::io(src.display(), e))?;
    craft_anything_platform::fs::write_atomic(&src.join("Runner.cs"), RUNNER_CS.as_bytes())?;
    craft_anything_platform::fs::write_atomic(&src.join("Runner.csproj"), RUNNER_CSPROJ.replace("TFM", &tfm).as_bytes())?;
    let out_dir = dir.join("out");
    let out = Process::new("dotnet")
        .args(["build", "-c", "Release", "--nologo", "-o"])
        .arg(out_dir.as_os_str())
        .arg(src.join("Runner.csproj").as_os_str())
        .cwd(&src)
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .env("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1")
        .timeout(BUILD_LIMIT)
        .idle_timeout(Duration::from_secs(300))
        .stdout_cap(4 << 20)
        .cancel_when(cancel)
        .label("dotnet build")
        .run()
        .map_err(no_sdk)?;
    if !out.success || !dll.is_file() {
        return Err(nonzero_error("dotnet build (the method runner)", &out));
    }
    Ok(dll)
}

/// A run's own folder in the store, removed when the run ends.
struct Work(PathBuf);

impl Work {
    fn new(store: &Path) -> Result<Work, ToolError> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        let dir = store.join("dotnet-run").join(format!("{}-{n}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| ToolError::io(dir.display(), e))?;
        Ok(Work(dir))
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Call `calls` in `assembly` (other assemblies it needs are looked for beside it and in
/// `search`), with one time limit for the whole run. One result per call, in order.
pub fn run(
    store: &Path,
    assembly: &Path,
    search: &[PathBuf],
    calls: &[MethodCall],
    timeout: Duration,
    cancel: impl Fn() -> bool + Send + Sync + Clone + 'static,
) -> Result<Vec<Value>, ToolError> {
    if calls.len() > MAX_CALLS {
        return Err(ToolError::invalid(format!("{} calls is more than {MAX_CALLS} in one run.", calls.len())));
    }
    if !assembly.is_file() {
        return Err(ToolError::invalid(format!("There's no assembly at {}.", assembly.display())));
    }
    let dll = runner(store, cancel.clone())?;
    let work = Work::new(store)?;
    let request = work.0.join("request.json");
    let result = work.0.join("result.json");
    let body = json!({"assembly": assembly, "search": search, "calls": calls});
    std::fs::write(&request, body.to_string()).map_err(|e| ToolError::io(request.display(), e))?;
    let out = Process::new("dotnet")
        .arg(dll.as_os_str())
        .arg(request.as_os_str())
        .arg(result.as_os_str())
        .cwd(&work.0)
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .timeout(timeout)
        .stdout_cap(1 << 20)
        .stderr_cap(1 << 20)
        .cancel_when(cancel)
        .label("dotnet method runner")
        .run()?;
    let Ok(text) = std::fs::read_to_string(&result) else {
        return Err(if out.success {
            ToolError::unsupported("The method runner wrote no results.")
        } else {
            nonzero_error("the method runner", &out)
                .with_remediation("A method that never returns, or that kills its process, stops the whole run; run it on its own to see which.")
        });
    };
    let v: Value = serde_json::from_str(&text).map_err(|e| ToolError::unsupported(format!("The method runner's results aren't JSON: {e}")))?;
    Ok(v.get("results").and_then(Value::as_array).cloned().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cases_input_becomes_a_call_and_outputs_compare_as_values() {
        assert_eq!(MethodCall::for_case("T", "M", &json!([1, 2])).args, vec![json!(1), json!(2)]);
        let c = MethodCall::for_case("T", "M", &json!({"args": [3], "fields": {"hp": 10}}));
        assert_eq!((c.args.len(), c.fields.get("hp")), (1, Some(&json!(10))));
        assert_eq!(MethodCall::for_case("T", "M", &json!(0.5)).args, vec![json!(0.5)]);
        assert!(MethodCall::for_case("T", "M", &Value::Null).args.is_empty());
        assert!(same(&json!(15), &json!(15.0)));
        assert!(same(&json!({"x": 1, "y": [2.5]}), &json!({"y": [2.5], "x": 1.0})));
        assert!(!same(&json!(1), &json!(2)) && !same(&json!({"x": 1}), &json!({"x": 1, "y": 2})));
        assert!(same(&json!({"threw": "DivideByZeroException"}), &json!({"threw": "System.DivideByZeroException: Attempted to divide by zero."})));
        assert!(!same(&json!({"threw": "ArgumentException"}), &json!({"threw": "System.DivideByZeroException: x"})));
        assert_eq!(outcome_of(&json!({"returned": 3})), Ok(json!(3)));
        assert!(outcome_of(&json!({"error": "no type"})).is_err());
    }

    /// Builds the helper with the installed SDK and calls a method of an assembly compiled for
    /// the test: run by hand (`--ignored`), as it needs the .NET SDK and takes a while.
    #[test]
    #[ignore = "needs the .NET SDK; builds the helper and a test assembly"]
    fn methods_of_a_real_assembly_are_called_by_reflection() {
        let store = tempfile::Builder::new().prefix("store").tempdir().unwrap();
        let lib = tempfile::Builder::new().prefix("lib").tempdir().unwrap();
        std::fs::write(
            lib.path().join("Lib.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>netstandard2.0</TargetFramework></PropertyGroup></Project>",
        )
        .unwrap();
        std::fs::write(
            lib.path().join("Lib.cs"),
            "namespace Game { public struct V { public float x; public float y; }\n\
             public class Rules { int hp; public static int Damage(int a, float r) => (int)(a * r) + 5;\n\
             public static V Scale(V v, float k) => new V { x = v.x * k, y = v.y * k };\n\
             public int Hit(int d) { hp -= d; return hp; }\n\
             public static int Div(int a, int b) => a / b; } }",
        )
        .unwrap();
        let built = Process::new("dotnet").args(["build", "-c", "Release", "-o", "out"]).cwd(lib.path()).timeout(BUILD_LIMIT).run().unwrap();
        assert!(built.success, "{}", built.stdout_text());
        let calls = vec![
            MethodCall::for_case("Game.Rules", "Damage", &json!([10, 0.5])),
            MethodCall::for_case("Game.Rules", "Scale", &json!([{"x": 1.0, "y": 2.0}, 3.0])),
            MethodCall::for_case("Game.Rules", "Hit", &json!({"args": [3], "fields": {"hp": 10}})),
            MethodCall::for_case("Game.Rules", "Div", &json!([1, 0])),
            MethodCall::for_case("Game.Nope", "X", &json!([])),
        ];
        let r = run(store.path(), &lib.path().join("out").join("Lib.dll"), &[], &calls, Duration::from_secs(120), || false).unwrap();
        assert_eq!(outcome_of(&r[0]), Ok(json!(10)));
        assert!(same(&outcome_of(&r[1]).unwrap(), &json!({"x": 3.0, "y": 6.0})), "{}", r[1]);
        assert_eq!(outcome_of(&r[2]), Ok(json!(7)));
        assert_eq!(r[2]["fields"]["hp"], 7);
        assert!(same(&json!({"threw": "DivideByZeroException"}), &outcome_of(&r[3]).unwrap()), "{}", r[3]);
        assert!(outcome_of(&r[4]).unwrap_err().contains("no type"));
    }
}
