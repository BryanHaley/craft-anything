//! `native_instructions_compare` for code that isn't machine code: a .NET assembly's methods,
//! Java or Dalvik bytecode, Visual Basic P-code, scored unit by unit
//! ([`craft_anything_analysis::unit_match`]).

use super::native_common::params_json;
use super::program_facts_tools::{INSTRUCTIONS_COMPARE_TOOL, InstructionsParams};
use super::static_input::{self, builder};
use crate::tool::{Ctx, ToolOutput};
use craft_anything_analysis::unit_match;
use craft_anything_evidence::{Authority, Confidence, Coverage, CoverageStatus, Limitation, Location, ToolError};
use craft_anything_formats::toolchain::entry::{Code, code_of};
use serde_json::{Value, json};

/// Lines shown side by side for one unit.
const SIDE_BY_SIDE_LINES: usize = 400;

/// The code a file carries when it isn't machine code (a .NET assembly, a class file or jar, a
/// dex, a VB P-code program): those are compared unit by unit.
pub fn bytecode_of(bytes: &[u8]) -> Option<Code> {
    code_of(bytes).map(|(c, _)| c).filter(|c| *c != Code::Native)
}

pub fn compare(ctx: &mut Ctx<'_>, p: &InstructionsParams, orig: static_input::Input, code: Code) -> Result<ToolOutput, ToolError> {
    let reb = static_input::load_path(&p.rebuild, p.max_file_bytes)?;
    ctx.cancel.check()?;
    let rcode = bytecode_of(&reb.bytes);
    if rcode != Some(code) {
        return Err(ToolError::invalid(format!(
            "the original is {}, but the rebuild is {}: they can't be compared unit by unit",
            code.name(),
            rcode.map_or("machine code or something else", Code::name)
        )));
    }
    ctx.report(None, format!("Reading the original's {}", code.name()));
    let o = unit_match::units_of(code, &orig.bytes).map_err(|e| ToolError::invalid(format!("the original: {e}")))?;
    ctx.cancel.check()?;
    let r = unit_match::units_of(code, &reb.bytes).map_err(|e| ToolError::invalid(format!("the rebuild: {e}")))?;
    ctx.cancel.check()?;
    // What two builds of one source disagree on: blanked on both sides.
    let noise = match &p.rebuild_again {
        Some(again) => {
            let b = static_input::load_path(again, p.max_file_bytes)?;
            let bu = unit_match::units_of(code, &b.bytes).map_err(|e| ToolError::invalid(format!("the second build: {e}")))?;
            Some(unit_match::Noise::between(&r, &bu))
        }
        None => None,
    };
    let (o, r) = match &noise {
        Some(n) => {
            let (mut o, mut r) = (o, r);
            n.apply(&mut o);
            n.apply(&mut r);
            (o, r)
        }
        None => (o, r),
    };
    let score = unit_match::score_units(&o, &r);
    let total = score.units.len();
    let (offset, limit) = if p.detail == super::Detail::Summary { (0, usize::MAX) } else { (p.offset, p.limit.clamp(1, super::native_common::MAX_LIMIT)) };
    let rows: Vec<Value> = score.units.iter().skip(offset).take(limit).map(|u| serde_json::to_value(u).unwrap_or(Value::Null)).collect();
    let more = offset.saturating_add(rows.len()) < total;
    let examined = rows.len();
    let mut result = json!({
        "code": code,
        "original": {"path": orig.path, "sha256": orig.subject.sha256, "units": o.len()},
        "rebuild": {"path": reb.path, "sha256": reb.subject.sha256, "units": r.len()},
        "percent": score.percent,
        "matched": score.matched,
        "out_of": score.out_of,
        "functions_in_scope": total,
        "functions_exact": score.exact,
        "functions": rows,
        "extra_in_rebuild": score.extra.iter().take(200).collect::<Vec<_>>(),
    });
    if let Some(n) = &noise {
        result["varies_between_builds"] = json!({
            "patterns": n.patterns.len(),
            "examples": n.patterns.iter().take(5).map(|(a, b)| format!("{a}*{b}")).collect::<Vec<_>>(),
            "units_not_compared": n.unequal_units.iter().take(20).collect::<Vec<_>>(),
        });
    }
    if let Some(name) = &p.function {
        let Some(ou) = o.iter().find(|u| u.name == *name || u.name.starts_with(&format!("{name}("))) else {
            return Err(ToolError::invalid(format!("{name:?} isn't a unit of the original")));
        };
        let ru = r.iter().find(|u| u.name == ou.name);
        let b = ru.map(|u| u.tokens.as_slice()).unwrap_or(&[]);
        let lines: Vec<Value> = (0..ou.tokens.len().max(b.len()))
            .take(SIDE_BY_SIDE_LINES)
            .map(|i| {
                let (x, y) = (ou.tokens.get(i), b.get(i));
                json!({"index": i, "original": x, "rebuild": y, "same": x.is_some() && x == y})
            })
            .collect();
        if let Value::Object(m) = &mut result {
            m.insert("side_by_side".into(), json!({"function": ou.name, "lines": lines, "cut": ou.tokens.len().max(b.len()) > SIDE_BY_SIDE_LINES}));
        }
    }
    let missing = score.units.iter().filter(|u| u.rebuild_insns.is_none()).count();
    let summary = format!(
        "The rebuild matches {}% of the original's {} ({} of {} instructions): {} of {} unit(s) exactly{}.",
        score.percent,
        code.name(),
        score.matched,
        score.out_of,
        score.exact,
        total,
        if missing > 0 { format!(", {missing} with nothing in the rebuild") } else { String::new() }
    );
    let mut lims = vec![if code == Code::VbPcode {
        Limitation::new(
            "p_code_by_byte",
            "P-code is compared byte by byte: no table of Visual Basic's P-code instructions is built in yet, so an operand that is a table index or offset counts as it is, and procedures pair by their place in their object (a compiled P-code program keeps no procedure names).",
        )
    } else {
        Limitation::new(
            "names_not_numbers",
            "Each instruction is compared as its opcode and what its operand names: a metadata token or constant-pool index as the member, type or string it stands for, a branch as the index of the instruction it reaches. Two builds that number their tables differently still match; a reference to a differently named member differs.",
        )
    }];
    if code == Code::Cil {
        lims.push(Limitation::new(
            "il_only",
            "Only method bodies' IL is compared: metadata (attributes, field layout, resources) and native code in a mixed-mode assembly aren't.",
        ));
    }
    if score.units.iter().any(|u| u.approximate) {
        lims.push(Limitation::new("approximate_rows", "Some units were too long or too different to compare exactly; their matched count is a lower bound."));
    }
    let coverage = Coverage {
        status: if more { CoverageStatus::Partial } else { CoverageStatus::Complete },
        examined: Some(examined as u64),
        total: Some(total as u64),
        next_offset: more.then(|| offset.saturating_add(limit) as u64),
    };
    let e = builder(ctx, INSTRUCTIONS_COMPARE_TOOL, reb.subject.clone(), params_json(p))
        .result(result)
        .summary(summary)
        .confidence(Confidence::Derived)
        .authority(Authority::OriginalFiles)
        .target_content(true)
        .limitations(lims)
        .coverage(coverage)
        .location(Location::new("path", orig.path.display().to_string()).with_label("original"))
        .location(Location::new("path", reb.path.display().to_string()).with_label("rebuild"))
        .build()?;
    Ok(ToolOutput::evidence(e))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    fn compare(original: &std::path::Path, rebuild: &std::path::Path) -> Result<serde_json::Value, craft_anything_evidence::ToolError> {
        let e = crate::Engine::new(crate::testing::session());
        e.call(super::INSTRUCTIONS_COMPARE_TOOL, json!({"original": original, "rebuild": rebuild}), crate::CallOptions::new(crate::Caller::Agent))
            .map(|o| o.to_json())
    }

    /// Bytecode goes unit by unit (not to the machine-code disassembler), and a rebuild that
    /// carries other code is refused in words.
    #[test]
    fn class_files_are_compared_method_by_method() {
        let dir = crate::testing::temp_dir();
        let class = craft_anything_testkit::java::hello_class();
        let (a, b) = (dir.join("A.class"), dir.join("B.class"));
        std::fs::write(&a, &class).unwrap();
        std::fs::write(&b, &class).unwrap();
        let v = compare(&a, &b).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(v["result"]["code"], json!("jvm"), "{v}");
        assert_eq!(v["result"]["percent"], json!(100.0), "{v}");
        assert!(v["result"]["functions"].as_array().is_some_and(|r| !r.is_empty()), "{v}");
        let (elf, _) = craft_anything_testkit::elf64(craft_anything_testkit::ElfArch::X86_64, true);
        let n = dir.join("native");
        std::fs::write(&n, elf).unwrap();
        let refused = compare(&a, &n).unwrap_err();
        assert!(refused.message.contains("can't be compared unit by unit"), "{refused:?}");
    }
}
