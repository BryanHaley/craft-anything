//! Craft Anything's matching decompiler: machine code to P-code to source that the original's own
//! compiler turns back into the same instructions, with no AI.

pub mod compiler;
pub mod facts;
pub mod image;
pub mod object;
pub mod pcode;
pub mod print;
pub mod program;
pub mod raise;
pub mod score;
pub mod shape;
pub mod split;
pub mod ssa;
pub mod structure;
pub mod tree;

use rayon::prelude::*;

/// Write each function's source, in one pass with no search.
pub fn decompile(s: &split::Split, entries: &[u32]) -> Vec<(u32, String)> {
    let Some(x86) = pcode::processor("x86") else { return Vec::new() };
    // SLEIGH is set up once for each stretch of work: it can't be shared.
    entries
        .par_chunks(entries.len().div_ceil(64).max(1))
        .flat_map_iter(|c| {
            let lifter = pcode::Lifter::new(x86).ok();
            c.iter().filter_map(move |e| Some((*e, source(s, *e, lifter.as_ref()?)?))).collect::<Vec<_>>()
        })
        .collect()
}

/// Changes to the tree that every function gets.
fn shape_up(source: &mut tree::Source, code: &[iced_x86::Instruction]) {
    let mut uses: std::collections::HashMap<tree::Var, u32> = std::collections::HashMap::new();
    tree::each_expr(&source.body, &mut |e| {
        if let tree::Expr::Var(v) = e {
            *uses.entry(*v).or_default() += 1;
        }
    });
    let mut body = std::mem::take(&mut source.body);
    tree::each_body_mut(&mut body, &mut |b| raise::join_copies(b, &uses, code));
    source.body = body;
}

fn source(s: &split::Split, entry: u32, lifter: &pcode::Lifter) -> Option<String> {
    let f = s.program.functions.get(&entry)?;
    let ssa = ssa::build(&s.program, f, &s.shapes, lifter)?;
    let raised = raise::raise(&ssa, &s.program, &s.shapes, raise::Choices { pointers: true, structures: true, object: true, ..raise::Choices::default() });
    let mut source = raised.source.clone();
    source.body = structure::structure(&s.program, &raised);
    shape_up(&mut source, &ssa.code);
    Some(print::print(&s.program, &source))
}
