//! The source tree: what's printed as C and C++, and what the search changes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ty {
    Void,
    /// Bytes, and whether it's signed.
    Int(u32, bool),
    Bool,
    Float(u32),
    /// An address of two words, a segment and a place in it ([`crate::short`]).
    Far,
    /// A class of so many words, passed by value, and its constructor when that's a function of
    /// the program (else 0).
    Class(u32, u32),
}

pub const INT: Ty = Ty::Int(4, true);

impl Ty {
    pub fn size(self) -> u32 {
        match self {
            Self::Void => 0,
            Self::Bool => 1,
            Self::Far => 8,
            Self::Class(n, _) => 4 * n,
            Self::Int(n, _) | Self::Float(n) => n,
        }
    }

    /// The bytes it has in memory; `short` when a word has two there and four here
    /// ([`crate::short`]).
    pub fn bytes(self, short: bool) -> u32 {
        match self {
            Self::Int(n, _) if short && n > 1 => n / 2,
            t => t.size(),
        }
    }

    /// The class's name, where it's one.
    pub fn class(self) -> Option<String> {
        match self {
            Self::Class(n, 0) => Some(format!("P{n}")),
            Self::Class(_, by) => Some(format!("P_{by:08x}")),
            _ => None,
        }
    }

    pub fn is_float(self) -> bool {
        matches!(self, Self::Float(_))
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Void => "void",
            Self::Far => "char far *",
            Self::Class(..) => "class",
            Self::Bool => "bool",
            Self::Int(1, true) => "char",
            Self::Int(1, false) => "unsigned char",
            Self::Int(2, true) => "short",
            Self::Int(2, false) => "unsigned short",
            Self::Int(8, true) => "__int64",
            Self::Int(8, false) => "unsigned __int64",
            Self::Int(_, true) => "int",
            Self::Int(_, false) => "unsigned int",
            Self::Float(4) => "float",
            Self::Float(_) => "double",
        }
    }
}

pub type Var = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Un {
    Neg,
    Not,
    /// `!`
    No,
    /// The bits of a variable for a whole number, read as a fraction.
    Bits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bin {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
    Both,
    Either,
}

impl Bin {
    pub fn text(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
            Self::And => "&",
            Self::Or => "|",
            Self::Xor => "^",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Both => "&&",
            Self::Either => "||",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Mul | Self::Div | Self::Rem => 10,
            Self::Add | Self::Sub => 9,
            Self::Shl | Self::Shr => 8,
            Self::Lt | Self::Le | Self::Gt | Self::Ge => 7,
            Self::Eq | Self::Ne => 6,
            Self::And => 5,
            Self::Xor => 4,
            Self::Or => 3,
            Self::Both => 2,
            Self::Either => 1,
        }
    }

    pub fn compares(self) -> bool {
        matches!(self, Self::Lt | Self::Le | Self::Gt | Self::Ge | Self::Eq | Self::Ne)
    }

    pub fn swapped(self) -> Self {
        match self {
            Self::Lt => Self::Gt,
            Self::Gt => Self::Lt,
            Self::Le => Self::Ge,
            Self::Ge => Self::Le,
            o => o,
        }
    }

    pub fn opposite(self) -> Option<Self> {
        Some(match self {
            Self::Lt => Self::Ge,
            Self::Ge => Self::Lt,
            Self::Gt => Self::Le,
            Self::Le => Self::Gt,
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            _ => return None,
        })
    }
}

/// How a call names what it calls.
#[derive(Debug, Clone, PartialEq)]
pub enum Who {
    /// A function of the program, by its address; `this` first when it's a member.
    At {
        at: u32,
        member: bool,
        fast: bool,
        stdcall: bool,
    },
    Import {
        at: u32,
        fast: bool,
        stdcall: bool,
    },
    /// Through the object's table: the slot's offset.
    Virtual(u32),
    Pointer {
        at: Box<Expr>,
        stdcall: bool,
    },
    /// A C library function the compiler knows itself.
    Named(&'static str),
    /// `new`: the class's constructor, the memory's size and what gives the memory. The
    /// arguments are the constructor's, without the object.
    New {
        at: u32,
        size: u32,
        from: u32,
    },
    /// Assembly the author wrote, a line each; `{}` is the place that's the one argument.
    Assembly(Vec<String>),
    /// What's done with a value before it's used further ([`Stmt::Then`]): gives it back.
    Then(usize),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Num(i64, Ty),
    Real(f64, u32),
    /// A string of the program, and where it is.
    Text(Vec<u8>, u32),
    /// The address of data of the program.
    Global(u32),
    Func(u32),
    Var(Var),
    This,
    /// In a constructor written out for an object inside the function: the function's own object.
    Outer,
    /// The address of a local object, or a place in it.
    Local(Var, i32),
    Un(Un, Box<Expr>),
    Bin(Bin, Box<Expr>, Box<Expr>),
    Cast(Ty, Box<Expr>),
    /// What's in memory there.
    At(Ty, Box<Expr>),
    Call(Box<Call>),
    /// Where the object is that a call makes for this expression alone, by the state that looks
    /// after it: the call hands it back, or is its constructor.
    Made(usize, Box<Call>),
    Choose(Box<Expr>, Box<Expr>, Box<Expr>),
    /// `(v = x)`, where a value is wanted: the place, and what it's given.
    Assign(Box<Expr>, Box<Expr>),
    /// `v++`, `v--`, or a step of more bytes: what the place held before.
    Step(Box<Expr>, i64),
    /// A variable's value, and then so much is added to it: `v++`.
    Stepped(Var, i64),
    /// An object of so many words made for a call where it takes its argument from, by the
    /// statements before ([`Stmt::Pass`]).
    Passed(Var, u32, u32),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub who: Who,
    pub args: Vec<Expr>,
    pub gives: Ty,
    pub varargs: bool,
    pub returns: bool,
    /// Where in the original the call is.
    pub addr: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Loop {
    /// Tested before each time round.
    While,
    /// Tested after.
    Do,
    /// Tested before each time round; so many statements at the body's end are its step.
    For(usize),
    Forever,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Case {
    pub values: Vec<i64>,
    pub default: bool,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Set(Var, Expr),
    /// Memory at the address gets the value.
    Store(Ty, Expr, Expr, u32),
    /// So many bytes copied whole, as a structure is.
    CopyAll(u32, Expr, Expr),
    /// The same for one of bytes, or of numbers of eight bytes: how many bytes it's in steps of.
    CopySteps(u32, u32, Expr, Expr),
    Do(Expr),
    If(Expr, Vec<Stmt>, Vec<Stmt>),
    Loop(Loop, Expr, Vec<Stmt>),
    Switch(Expr, Vec<Case>),
    Return(Option<Expr>),
    Goto(u32),
    Label(u32),
    /// Where a variable is declared, when that isn't at the start of the function.
    Here(Var),
    Break,
    Continue,
    /// The object that a state looks after begins, or ends.
    Mark(usize, bool),
    /// An object with a destructor: what makes it, and what's done while it's there.
    Scope(usize, Vec<Stmt>, Vec<Stmt>),
    /// Simple statements in one expression, `(a = f(), b = a->x)`: what a call gives is there until
    /// the last.
    Together(Vec<Self>),
    /// Return an object, made by these.
    Give(Vec<Stmt>),
    /// What makes the object the next statement passes by value ([`crate::passed`]).
    Pass(Var, Vec<Stmt>),
    /// What a call in the next statement does with its value, which is `this` here ([`Who::Then`]).
    Then(usize, Vec<Stmt>),
}

/// A part of a part, made by a constructor of its own.
#[derive(Debug, Clone, PartialEq)]
pub struct Inner {
    pub off: i64,
    pub size: i64,
    pub make: Vec<Stmt>,
    /// The part gets a table of virtual functions before that.
    pub table: bool,
}

/// Where an object with a destructor is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Where {
    Local(Var),
    Param(Var),
    /// A part of `this`, so far in.
    Member(i32),
    /// Made where a pointer says (`new (p) T`), and not ended here.
    Placed(Var),
}

/// An object with a destructor, by the state that looks after it.
#[derive(Debug, Clone, PartialEq)]
pub struct Thing {
    pub at: Where,
    pub by: u32,
    /// The destructor's own source, when the original had it where it could be inlined.
    pub code: Option<Arc<Source>>,
    /// It's made in the one statement of its scope.
    pub inline: bool,
    /// It's an array ([`crate::many`]).
    pub many: Option<Many>,
}

/// An array of objects: how big one is, how many there are, and the constructor and destructor of
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Many {
    pub size: u32,
    pub count: u32,
    pub make: u32,
    pub end: u32,
}

/// The state of the object a function hands back.
pub const RETURNED: usize = usize::MAX;

/// Added to the size of a structure a call gives back that nothing needs doing to at its end: no
/// state looks after it.
pub const PLAIN: usize = 1 << 24;

/// What the function is to its class.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Whole {
    #[default]
    Plain,
    /// Each part's state and the statements that make it.
    Constructor(Vec<(usize, Vec<Stmt>)>),
    Destructor,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Role {
    Param(u32),
    Local,
    /// So many bytes of memory on the stack.
    Object(u32),
    /// Where the arguments without names start.
    Rest,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Slot {
    pub role: Role,
    pub ty: Ty,
}

/// A function ready to print.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Source {
    pub entry: u32,
    pub vars: Vec<Slot>,
    /// The stack pointer the function was entered with, as those places count.
    pub top: i32,
    /// How far below the stack pointer the function was entered with each object starts.
    pub places: BTreeMap<Var, i32>,
    /// One of those that's an array of characters.
    pub buffer: Option<Var>,
    /// The register each variable is in, for those that are in one.
    pub homes: BTreeMap<Var, u32>,
    /// Variables that are addresses of two words ([`crate::short`]).
    pub far: BTreeSet<Var>,
    /// Stores, by address, of something worked out from what an instruction before had loaded there.
    pub anew: BTreeSet<u32>,
    /// Stores, by address, of a table that another is put in place of ([`crate::phrases`]).
    pub twice: BTreeSet<u32>,
    /// Stores, by address, that add a number below nothing.
    pub adds: BTreeSet<u32>,
    /// Each variable is in a register or on the stack, and never in both.
    pub steady: bool,
    /// Those that are in one place one after the other: the first, and another.
    pub one_home: Vec<(Var, Var)>,
    /// Those of them that are each in a block of its own.
    pub scoped: BTreeSet<Var>,
    /// Stores of a number that was in a register, and which.
    pub kept: BTreeMap<u32, u32>,
    pub gives: Option<Ty>,
    pub member: bool,
    pub fast: bool,
    pub stdcall: bool,
    /// Its compiler chose the registers some arguments come in, as it does for a `static` function.
    pub chosen: bool,
    /// It's ready for something thrown, which no code left in it does.
    pub idle: bool,
    /// It gives back whether what its code gives, written in one put into it, is nothing:
    /// how wide that is, or 0.
    pub turned: u32,
    /// The arguments are the words of one structure.
    pub gathered: bool,
    /// Every argument in order: its type, and the variable that is it when it's used.
    pub params: Vec<(Ty, Option<Var>)>,
    pub body: Vec<Stmt>,
    /// The first argument is room for the object it hands back.
    pub object: bool,
    pub things: BTreeMap<usize, Thing>,
    pub whole: Whole,
    /// The table of virtual functions a constructor or destructor gives the object: the compiler
    /// does it, so it's not among the statements.
    pub table: Option<u32>,
    /// The constructor of the class its class is built on, which a constructor calls first.
    pub base: Option<Call>,
    /// Statements at its start that a constructor put inline did, before the object had its own
    /// table ([`crate::classes`]).
    pub inherited: usize,
    /// Stores, by address, of a function that isn't the one others here store, though the linker
    /// put them in one place as their code is the same: a number for each.
    pub apart: BTreeMap<u32, usize>,
    /// What a part's constructor has first that's a part of that part, by the part's state.
    pub inner: BTreeMap<usize, Inner>,
    /// Variables with what's in an object, which are only that if nothing else needs them.
    pub mirrored: Vec<Var>,
    /// States whose objects are left as plain code, and why.
    pub left: Vec<(usize, &'static str)>,
    /// Constants that variables stand for in what makes an object, each with its number
    /// ([`crate::print::made`]).
    pub consts: BTreeMap<Var, (usize, Expr)>,
    /// Labels something jumps to.
    pub notes: BTreeMap<u32, String>,
}

impl Expr {
    pub fn num(v: i64) -> Self {
        Self::Num(v, INT)
    }

    pub fn bin(op: Bin, a: Self, b: Self) -> Self {
        Self::Bin(op, Box::new(a), Box::new(b))
    }

    pub fn cast(ty: Ty, e: Self) -> Self {
        match e {
            Self::Cast(t, x) if t.size() == ty.size() && !t.is_float() && !ty.is_float() => Self::cast(ty, *x),
            e => Self::Cast(ty, Box::new(e)),
        }
    }

    pub fn ty(&self, vars: &[Slot]) -> Ty {
        match self {
            Self::Num(_, t) | Self::Cast(t, _) | Self::At(t, _) => *t,
            Self::Real(_, n) => Ty::Float(*n),
            Self::Text(..) | Self::Global(_) | Self::Func(_) | Self::This | Self::Outer | Self::Local(..) | Self::Made(..) => INT,
            Self::Passed(_, n, by) => Ty::Class(*n, *by),
            Self::Var(v) | Self::Stepped(v, _) => vars.get(*v).map_or(INT, |s| s.ty),
            Self::Un(Un::No, _) => Ty::Bool,
            Self::Un(Un::Bits, _) => Ty::Float(4),
            Self::Un(_, a) => promoted(a.ty(vars)),
            Self::Bin(o, ..) if o.compares() || matches!(o, Bin::Both | Bin::Either) => Ty::Bool,
            Self::Bin(Bin::Shl | Bin::Shr, a, _) => promoted(a.ty(vars)),
            Self::Bin(_, a, b) | Self::Choose(_, a, b) => together(a.ty(vars), b.ty(vars)),
            Self::Call(c) => c.gives,
            Self::Assign(v, _) | Self::Step(v, _) => v.ty(vars),
        }
    }

    /// The opposite of a condition, in its simplest form.
    pub fn opposite(self) -> Self {
        match self {
            Self::Un(Un::No, e) => *e,
            Self::Bin(Bin::Both, a, b) => Self::bin(Bin::Either, a.opposite(), b.opposite()),
            Self::Bin(Bin::Either, a, b) => Self::bin(Bin::Both, a.opposite(), b.opposite()),
            Self::Bin(o @ (Bin::Eq | Bin::Ne), a, b) => Self::Bin(if o == Bin::Eq { Bin::Ne } else { Bin::Eq }, a, b),
            Self::Bin(o, a, b) if o.compares() && !a.has_float() && !b.has_float() => Self::Bin(o.opposite().unwrap_or(o), a, b),
            e => Self::Un(Un::No, Box::new(e)),
        }
    }

    /// Whether a number of the floating-point kind may be compared here: then the opposite of
    /// less isn't more or the same.
    fn has_float(&self) -> bool {
        match self {
            Self::Real(..) => true,
            Self::Cast(t, _) | Self::At(t, _) => t.is_float(),
            Self::Un(_, a) => a.has_float(),
            Self::Bin(_, a, b) => a.has_float() || b.has_float(),
            Self::Call(c) => c.gives.is_float(),
            Self::Choose(_, a, b) => a.has_float() || b.has_float(),
            _ => false,
        }
    }

    pub fn parts(&self) -> Vec<&Self> {
        match self {
            Self::Un(_, a) | Self::Cast(_, a) | Self::At(_, a) | Self::Step(a, _) => vec![a],
            Self::Bin(_, a, b) | Self::Assign(a, b) => vec![a, b],
            Self::Choose(a, b, c) => vec![a, b, c],
            Self::Call(c) | Self::Made(_, c) => match &c.who {
                Who::Pointer { at, .. } => c.args.iter().chain([&**at]).collect(),
                _ => c.args.iter().collect(),
            },
            _ => Vec::new(),
        }
    }

    pub fn parts_mut(&mut self) -> Vec<&mut Self> {
        match self {
            Self::Un(_, a) | Self::Cast(_, a) | Self::At(_, a) | Self::Step(a, _) => vec![a],
            Self::Bin(_, a, b) | Self::Assign(a, b) => vec![a, b],
            Self::Choose(a, b, c) => vec![a, b, c],
            Self::Call(c) | Self::Made(_, c) => match &mut c.who {
                Who::Pointer { at, .. } => c.args.iter_mut().chain([&mut **at]).collect(),
                _ => c.args.iter_mut().collect(),
            },
            _ => Vec::new(),
        }
    }

    pub fn each(&self, f: &mut dyn FnMut(&Self)) {
        f(self);
        for p in self.parts() {
            p.each(f);
        }
    }

    /// Whether it's the address of something named.
    pub fn is_address(&self) -> bool {
        matches!(self, Self::Text(..) | Self::Global(_) | Self::Func(_) | Self::Local(..))
    }

    /// Every expression inside, the innermost first.
    pub fn each_mut(&mut self, f: &mut dyn FnMut(&mut Self)) {
        for p in self.parts_mut() {
            p.each_mut(f);
        }
        f(self);
    }
}

pub fn promoted(t: Ty) -> Ty {
    match t {
        Ty::Bool | Ty::Int(1 | 2, _) => INT,
        t => t,
    }
}

pub fn together(a: Ty, b: Ty) -> Ty {
    let (a, b) = (promoted(a), promoted(b));
    match (a, b) {
        (Ty::Float(x), Ty::Float(y)) => Ty::Float(x.max(y)),
        (Ty::Float(x), _) | (_, Ty::Float(x)) => Ty::Float(x),
        (Ty::Int(x, p), Ty::Int(y, q)) => Ty::Int(
            x.max(y),
            if x == y {
                p && q
            } else if x > y {
                p
            } else {
                q
            },
        ),
        (a, _) => a,
    }
}

impl Stmt {
    pub fn exprs(&self) -> Vec<&Expr> {
        match self {
            Self::Set(_, e) | Self::Do(e) | Self::If(e, ..) | Self::Loop(_, e, _) | Self::Switch(e, _) => vec![e],
            Self::Store(_, a, b, _) | Self::CopyAll(_, a, b) | Self::CopySteps(_, _, a, b) => vec![a, b],
            Self::Return(e) => e.iter().collect(),
            _ => Vec::new(),
        }
    }

    pub fn exprs_mut(&mut self) -> Vec<&mut Expr> {
        match self {
            Self::Set(_, e) | Self::Do(e) | Self::If(e, ..) | Self::Loop(_, e, _) | Self::Switch(e, _) => vec![e],
            Self::Store(_, a, b, _) | Self::CopyAll(_, a, b) | Self::CopySteps(_, _, a, b) => vec![a, b],
            Self::Return(e) => e.iter_mut().collect(),
            _ => Vec::new(),
        }
    }

    pub fn bodies(&self) -> Vec<&Vec<Self>> {
        match self {
            Self::If(_, a, b) | Self::Scope(_, a, b) => vec![a, b],
            Self::Loop(_, _, b) | Self::Together(b) | Self::Give(b) | Self::Pass(_, b) | Self::Then(_, b) => vec![b],
            Self::Switch(_, c) => c.iter().map(|c| &c.body).collect(),
            _ => Vec::new(),
        }
    }

    pub fn bodies_mut(&mut self) -> Vec<&mut Vec<Self>> {
        match self {
            Self::If(_, a, b) | Self::Scope(_, a, b) => vec![a, b],
            Self::Loop(_, _, b) | Self::Together(b) | Self::Give(b) | Self::Pass(_, b) | Self::Then(_, b) => vec![b],
            Self::Switch(_, c) => c.iter_mut().map(|c| &mut c.body).collect(),
            _ => Vec::new(),
        }
    }
}

/// Every statement, outer ones first.
pub fn each_stmt(body: &[Stmt], f: &mut dyn FnMut(&Stmt)) {
    for s in body {
        f(s);
        for b in s.bodies() {
            each_stmt(b, f);
        }
    }
}

/// Every list of statements, inner ones first.
pub fn each_body_mut(body: &mut Vec<Stmt>, f: &mut dyn FnMut(&mut Vec<Stmt>)) {
    for s in body.iter_mut() {
        for b in s.bodies_mut() {
            each_body_mut(b, f);
        }
    }
    f(body);
}

pub fn each_expr(body: &[Stmt], f: &mut dyn FnMut(&Expr)) {
    each_stmt(body, &mut |s| {
        for e in s.exprs() {
            e.each(f);
        }
    });
}

pub fn each_expr_mut(body: &mut Vec<Stmt>, f: &mut dyn FnMut(&mut Expr)) {
    each_body_mut(body, &mut |b| {
        for s in b {
            for e in s.exprs_mut() {
                e.each_mut(f);
            }
        }
    });
}
