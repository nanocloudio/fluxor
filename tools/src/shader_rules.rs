//! A file of pixel rules, written once in Rust, as WGSL.
//!
//! `crates/fluxor-sdk/src/video/raster/rules.rs` holds the only definitions
//! of what a drawn pixel becomes. A processor compiles it; a GPU runs what
//! [`translate`] makes of the same text. The two give the same bytes because
//! the file is written in a strict part of Rust whose meaning WGSL shares,
//! and because anything else is refused here, naming the line, rather than
//! translated into something close.
//!
//! What is taken:
//!
//! - `u32`, `i32` and `bool`; `usize` as an index or a shift; records of
//!   them; fixed arrays; tuples that are taken apart where they are made;
//! - constants, functions that return a value, `macro_rules!` of one arm,
//!   closures that are one expression;
//! - `if`, `return`, `for` over a constant range, assignment;
//! - `min`, `max`, `clamp` between constants, `checked_div(d).unwrap_or(v)`.
//!
//! Where the languages part, the difference is closed or refused:
//!
//! - **Types of literals.** Rust infers one from any later use. A literal
//!   here takes its type from what stands beside it, or states it.
//! - **Division.** By a constant above zero, or by `checked_div`, which
//!   becomes a function that tests the divisor. WGSL leaves a division by
//!   zero to be whatever the constant evaluator or the driver makes of it.
//! - **Shifts.** By a constant below 32, or by a value masked to 31, as a
//!   release build of Rust does.
//! - **Indexing.** By a constant inside the array, or by a value held to it.
//! - **Constant arithmetic.** Worked out here, where a result outside its
//!   type is an error; WGSL refuses the whole shader for one.
//! - **Precedence.** Every operation is bracketed: WGSL refuses most mixed
//!   `&`, `|` and `<<` that Rust accepts.
//! - **Loops.** At most [`LOOP_MAX`] times round, known when translated: a
//!   shader that does not end takes the device with it.
//! - **Order.** WGSL has no expression with statements in it, so those of an
//!   operand go before the whole. Nothing in an operand may assign outside
//!   it, so no order can be told from another.
//!
//! Arithmetic at run time wraps in both languages. That a rule's sums stay
//! inside 32 bits is the rule file's promise, held by its own tests, which
//! run it with overflow checks.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use proc_macro2::{Group, Ident, Span, TokenStream, TokenTree};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{
    parse2, BinOp, Block, Expr, ExprCall, ExprClosure, ExprForLoop, ExprIf, ExprMethodCall, Fields,
    FnArg, Item, ItemFn, ItemStruct, Lit, Local, Macro, Member, Pat, RangeLimits, ReturnType, Stmt,
    Token, Type, UnOp,
};

/// The most times round a loop goes.
pub const LOOP_MAX: i64 = 64;

/// `source`, Rust in the shared part, as WGSL: the same constants, records
/// and functions under the same names. `name` is what an error calls the
/// file.
pub fn translate(name: &str, source: &str) -> Result<String, String> {
    let file =
        syn::parse_file(source).map_err(|e| format!("{name}:{}: {e}", e.span().start().line))?;
    Rules::default()
        .file(name, file.items)
        .map_err(|r| format!("{name}:{}: {}", r.line, r.what))
}

/// The shader that draws a scene (`fluxor_sdk::video::raster::scene`), from
/// the SDK's `video/raster` directory, in three parts, each with the name of the
/// file a build writes it to:
///
/// - what its two forms share: the pixel rules and the record layout
///   translated, and the use both make of them (`shared.wgsl`);
/// - the full form (`scene.wgsl`), to go behind that;
/// - the light form (`plain.wgsl`), to go behind that in its place, with a last
///   line that says which `LISTS_*` the lists have, `const GIVEN: u32 = …;`.
#[allow(
    dead_code,
    reason = "a build script that mounts this file to translate rules alone draws no scene"
)]
pub fn scene(raster: &Path) -> Result<[(&'static str, String); 3], String> {
    let read = |name: &str| {
        let path = raster.join(name);
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let mut both = String::new();
    for name in ["rules.rs", "layout.rs"] {
        both += &translate(name, &read(name)?)?;
        both.push('\n');
    }
    both += &read("shared.wgsl")?;
    Ok([
        ("raster_shared.wgsl", both),
        ("raster_scene.wgsl", read("scene.wgsl")?),
        ("raster_plain.wgsl", read("plain.wgsl")?),
    ])
}

/// Why a line is not translated.
struct Refusal {
    line: usize,
    what: String,
}

type Take<T> = Result<T, Refusal>;

/// Refuse `at` with the reason.
fn refuse<T>(at: &impl Spanned, what: impl Into<String>) -> Take<T> {
    Err(Refusal {
        line: at.span().start().line,
        what: what.into(),
    })
}

/// The end of a refusal that names something the shared part leaves out.
const OUTSIDE: &str = "is outside the part of Rust a shader shares";

#[derive(Clone, PartialEq, Debug)]
enum Ty {
    U32,
    I32,
    /// `usize`: what indexes and shifts.
    Index,
    Bool,
    Array(Box<Ty>, i64),
    Record(String),
}

impl Ty {
    fn integer(&self) -> bool {
        matches!(self, Ty::U32 | Ty::I32 | Ty::Index)
    }

    fn rust(&self) -> String {
        match self {
            Ty::U32 => "u32".into(),
            Ty::I32 => "i32".into(),
            Ty::Index => "usize".into(),
            Ty::Bool => "bool".into(),
            Ty::Array(t, n) => format!("[{}; {n}]", t.rust()),
            Ty::Record(n) => n.clone(),
        }
    }

    /// Two to four integers are a vector, which a GPU holds in one register
    /// and WGSL lets a value of be indexed.
    fn vector(&self) -> bool {
        matches!(self, Ty::Array(t, 2..=4) if matches!(**t, Ty::U32 | Ty::I32))
    }

    fn wgsl(&self) -> String {
        match self {
            Ty::U32 | Ty::Index => "u32".into(),
            Ty::I32 => "i32".into(),
            Ty::Bool => "bool".into(),
            Ty::Array(t, n) if self.vector() => format!("vec{n}<{}>", t.wgsl()),
            Ty::Array(t, n) => format!("array<{}, {n}>", t.wgsl()),
            Ty::Record(n) => n.clone(),
        }
    }

    /// The least and the most a constant of the type may be. An index is
    /// held to what WGSL has for one.
    fn range(&self) -> (i64, i64) {
        match self {
            Ty::I32 => (i64::from(i32::MIN), i64::from(i32::MAX)),
            _ => (0, i64::from(u32::MAX)),
        }
    }

    /// `v`, inside the type's range, as text.
    fn literal(&self, v: i64) -> String {
        match self {
            Ty::I32 if v == i64::from(i32::MIN) => "i32(-2147483648)".into(),
            Ty::I32 if v < 0 => format!("({v}i)"),
            Ty::I32 => format!("{v}i"),
            _ => format!("{v}u"),
        }
    }
}

/// An expression's value: one, or a tuple's several, or none because the
/// expression never gives one (`return`).
#[derive(Clone)]
enum Value {
    One(Operand),
    Several(Vec<Value>),
    Never,
}

#[derive(Clone)]
struct Operand {
    /// WGSL with nothing to bracket.
    text: String,
    ty: Ty,
    /// What it is, when that is known here.
    constant: Option<i64>,
}

impl Operand {
    fn new(text: impl Into<String>, ty: Ty) -> Operand {
        Operand {
            text: text.into(),
            ty,
            constant: None,
        }
    }

    fn constant(v: i64, ty: Ty) -> Operand {
        Operand {
            text: ty.literal(v),
            constant: Some(v),
            ty,
        }
    }
}

/// What a name stands for in a scope.
#[derive(Clone)]
enum Name {
    Value {
        it: Operand,
        mutable: bool,
    },
    Several(Vec<Value>),
    /// Written out at each call.
    Closure(ExprClosure),
    /// A macro's argument: read in the scopes of the call, the first
    /// `depth`.
    Argument(Expr, usize),
}

#[derive(Clone)]
struct Function {
    params: Vec<Ty>,
    result: Ty,
}

struct OneArm {
    /// Each parameter with its kind.
    params: Vec<(String, String)>,
    body: TokenStream,
}

/// The file, and the function being written.
#[derive(Default)]
struct Rules {
    consts: HashMap<String, Operand>,
    records: HashMap<String, Vec<(String, Ty)>>,
    functions: HashMap<String, Function>,
    macros: HashMap<String, OneArm>,
    /// What each function calls, for the ring of calls WGSL has no stack for.
    calls: HashMap<String, Vec<(String, usize)>>,
    /// The `checked_div` helpers used, by type.
    divides: HashSet<&'static str>,

    /// The function being written, its result and its statements.
    here: String,
    result: Option<Ty>,
    lines: Vec<String>,
    scopes: Vec<HashMap<String, Name>>,
    /// Scopes below this one belong to what surrounds the operand being
    /// read, which may not assign them.
    floor: usize,
    /// Names given out in the function.
    given: HashSet<String>,
    /// Macros being written out, for one that calls itself.
    open_macros: Vec<String>,
}

impl Rules {
    // ── The file ─────────────────────────────────────────────────────────

    fn file(mut self, name: &str, items: Vec<Item>) -> Take<String> {
        // Names first: an item may use one written below it.
        let (mut consts, mut records, mut functions) = (vec![], vec![], vec![]);
        for item in items {
            match item {
                Item::Const(c) => {
                    attributes(&c.attrs)?;
                    consts.push(c);
                }
                Item::Struct(s) => {
                    attributes(&s.attrs)?;
                    self.module_name(&s.ident)?;
                    self.records.insert(s.ident.to_string(), vec![]);
                    records.push(s);
                }
                Item::Fn(f) => {
                    attributes(&f.attrs)?;
                    self.module_name(&f.sig.ident)?;
                    functions.push(f);
                }
                Item::Macro(m) => {
                    attributes(&m.attrs)?;
                    let Some(ident) = &m.ident else {
                        return refuse(&m, format!("a macro called at the top {OUTSIDE}"));
                    };
                    let arm = one_arm(&m.mac)?;
                    self.macros.insert(ident.to_string(), arm);
                }
                // A macro's name given to the files around this one.
                Item::Use(u)
                    if matches!(&u.tree, syn::UseTree::Name(n)
                        if self.macros.contains_key(&n.ident.to_string())) => {}
                other => return refuse(&other, format!("this item {OUTSIDE}")),
            }
        }
        let mut out =
            format!("// Translated from {name} by fluxor_tools::shader_rules. Not to be edited.\n");
        for c in &consts {
            self.module_name(&c.ident)?;
            let ty = self.ty(&c.ty)?;
            let it = self.operand(&c.expr, Some(&ty))?;
            let Some(v) = it.constant else {
                return refuse(c, format!("a constant that is not a number {OUTSIDE}"));
            };
            let n = c.ident.to_string();
            let _ = writeln!(out, "const {n}: {} = {};", ty.wgsl(), it.text);
            self.consts.insert(
                n.clone(),
                Operand {
                    text: n,
                    ty,
                    constant: Some(v),
                },
            );
        }
        for s in &records {
            let fields = self.fields(s)?;
            let _ = writeln!(out, "\nstruct {} {{", s.ident);
            for (n, t) in &fields {
                let _ = writeln!(out, "    {n}: {},", t.wgsl());
            }
            out.push_str("}\n");
            self.records.insert(s.ident.to_string(), fields);
        }
        for f in &functions {
            let function = self.signature(f)?;
            self.functions.insert(f.sig.ident.to_string(), function);
        }
        let mut text = String::new();
        for f in &functions {
            text.push_str(&self.function(f)?);
        }
        for f in &functions {
            self.no_ring(&f.sig.ident)?;
        }
        for ty in ["i32", "u32"] {
            if self.divides.contains(ty) {
                out.push_str(&checked_div(ty));
            }
        }
        out.push_str(&text);
        Ok(out)
    }

    /// A name of the file's own must be one WGSL leaves free.
    fn module_name(&self, name: &Ident) -> Take<()> {
        if reserved(&name.to_string()) {
            return refuse(name, format!("`{name}` is a word of WGSL's: rename it"));
        }
        Ok(())
    }

    fn fields(&self, s: &ItemStruct) -> Take<Vec<(String, Ty)>> {
        let Fields::Named(named) = &s.fields else {
            return refuse(s, format!("a record without field names {OUTSIDE}"));
        };
        if !s.generics.params.is_empty() {
            return refuse(s, format!("a generic record {OUTSIDE}"));
        }
        let mut fields = vec![];
        for f in &named.named {
            attributes(&f.attrs)?;
            let Some(ident) = &f.ident else {
                return refuse(f, format!("a record without field names {OUTSIDE}"));
            };
            self.module_name(ident)?;
            fields.push((ident.to_string(), self.ty(&f.ty)?));
        }
        Ok(fields)
    }

    fn signature(&self, f: &ItemFn) -> Take<Function> {
        let sig = &f.sig;
        if !sig.generics.params.is_empty() || sig.asyncness.is_some() || sig.unsafety.is_some() {
            return refuse(sig, format!("this function {OUTSIDE}"));
        }
        let ReturnType::Type(_, result) = &sig.output else {
            return refuse(
                sig,
                "a function here returns a value: nothing else can come of it",
            );
        };
        let mut params = vec![];
        for p in &sig.inputs {
            match p {
                FnArg::Typed(p) => params.push(self.ty(&p.ty)?),
                FnArg::Receiver(_) => return refuse(p, format!("a method {OUTSIDE}")),
            }
        }
        Ok(Function {
            params,
            result: self.ty(result)?,
        })
    }

    fn function(&mut self, f: &ItemFn) -> Take<String> {
        let name = f.sig.ident.to_string();
        let sig = self.functions[&name].clone();
        self.here.clone_from(&name);
        self.result = Some(sig.result.clone());
        self.lines.clear();
        self.scopes = vec![HashMap::new()];
        self.floor = 0;
        self.given.clear();
        let mut params = vec![];
        for (p, ty) in f.sig.inputs.iter().zip(&sig.params) {
            let FnArg::Typed(p) = p else { continue };
            let Pat::Ident(i) = &*p.pat else {
                return refuse(p, format!("this parameter {OUTSIDE}"));
            };
            if i.mutability.is_some() {
                return refuse(
                    p,
                    "a parameter is not assigned: give it a name of its own first",
                );
            }
            let text = self.bind(&i.ident, Operand::new("", ty.clone()), false);
            params.push(format!("{text}: {}", ty.wgsl()));
        }
        self.tail_block(&f.block)?;
        let mut out = format!(
            "\nfn {name}({}) -> {} {{\n",
            params.join(", "),
            sig.result.wgsl()
        );
        let mut depth = 1usize;
        for line in &self.lines {
            if line.starts_with('}') {
                depth -= 1;
            }
            let _ = writeln!(out, "{}{line}", "    ".repeat(depth));
            if line.ends_with('{') {
                depth += 1;
            }
        }
        out.push_str("}\n");
        Ok(out)
    }

    /// Refuse a function that comes back to itself.
    fn no_ring(&self, name: &Ident) -> Take<()> {
        let me = name.to_string();
        let mut seen = HashSet::new();
        let mut next = vec![me.clone()];
        while let Some(n) = next.pop() {
            for (called, _) in self.calls.get(&n).into_iter().flatten() {
                if *called == me {
                    return refuse(name, format!("`{me}` calls itself: a shader has no stack"));
                }
                if seen.insert(called.clone()) {
                    next.push(called.clone());
                }
            }
        }
        Ok(())
    }

    // ── Types ────────────────────────────────────────────────────────────

    fn ty(&self, t: &Type) -> Take<Ty> {
        match t {
            Type::Path(p) if p.qself.is_none() => {
                let Some(ident) = p.path.get_ident() else {
                    return refuse(t, format!("this type {OUTSIDE}"));
                };
                match ident.to_string().as_str() {
                    "u32" => Ok(Ty::U32),
                    "i32" => Ok(Ty::I32),
                    "usize" => Ok(Ty::Index),
                    "bool" => Ok(Ty::Bool),
                    n if self.records.contains_key(n) => Ok(Ty::Record(n.into())),
                    n => refuse(t, format!("the type `{n}` {OUTSIDE}")),
                }
            }
            // A shader passes a record by value; nothing can write it.
            Type::Reference(r) if r.mutability.is_none() => self.ty(&r.elem),
            Type::Paren(p) => self.ty(&p.elem),
            Type::Group(g) => self.ty(&g.elem),
            Type::Array(a) => {
                let Expr::Lit(l) = &a.len else {
                    return refuse(t, "an array's length is a number here");
                };
                let Lit::Int(n) = &l.lit else {
                    return refuse(t, "an array's length is a number here");
                };
                match n.base10_parse::<i64>() {
                    Ok(n @ 1..=256) => Ok(Ty::Array(Box::new(self.ty(&a.elem)?), n)),
                    _ => refuse(t, "an array here holds 1 to 256 values"),
                }
            }
            _ => refuse(t, format!("this type {OUTSIDE}")),
        }
    }

    // ── Names ────────────────────────────────────────────────────────────

    /// A name for `name` that the function has not given and WGSL and the
    /// file have not taken. Rust lets a second `let` of a name stand beside
    /// the first; WGSL does not.
    fn fresh(&mut self, name: &str) -> String {
        let name = name.trim_start_matches('_');
        let name = if name.is_empty() { "unnamed" } else { name };
        let taken = |s: &Self, n: &str| {
            reserved(n)
                || s.given.contains(n)
                || s.consts.contains_key(n)
                || s.functions.contains_key(n)
                || s.records.contains_key(n)
        };
        let mut n = name.to_string();
        let mut i = 1;
        while taken(self, &n) {
            i += 1;
            n = format!("{name}_{i}");
        }
        self.given.insert(n.clone());
        n
    }

    fn define(&mut self, name: String, what: Name) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, what);
        }
    }

    /// Give `name` a value: the WGSL name it goes by.
    fn bind(&mut self, name: &Ident, it: Operand, mutable: bool) -> String {
        let text = self.fresh(&name.to_string());
        self.define(
            name.to_string(),
            Name::Value {
                it: Operand::new(text.clone(), it.ty),
                mutable,
            },
        );
        text
    }

    fn find(&self, name: &str) -> Option<(usize, Name)> {
        self.scopes
            .iter()
            .enumerate()
            .rev()
            .find_map(|(i, s)| Some((i, s.get(name)?.clone())))
    }

    fn line(&mut self, line: impl Into<String>) {
        self.lines.push(line.into());
    }

    // ── Statements ───────────────────────────────────────────────────────

    /// The block a function's value comes from: each way through it ends in
    /// `return`.
    fn tail_block(&mut self, b: &Block) -> Take<()> {
        self.scopes.push(HashMap::new());
        let (last, before) = match b.stmts.split_last() {
            Some(s) => s,
            None => return refuse(b, "a block that gives nothing where a value is wanted"),
        };
        for s in before {
            self.statement(s)?;
        }
        match last {
            Stmt::Expr(e, None) => self.tail(e)?,
            Stmt::Macro(m) if m.semi_token.is_none() => self.with_macro(&m.mac, Rules::tail)?,
            Stmt::Expr(Expr::Return(_), Some(_)) => self.statement(last)?,
            _ => return refuse(last, "a function's last line is its value here"),
        }
        self.scopes.pop();
        Ok(())
    }

    fn tail(&mut self, e: &Expr) -> Take<()> {
        match e {
            Expr::If(i) => {
                closed(i)?;
                self.branches(i, &mut Rules::tail_block)
            }
            Expr::Block(b) if b.label.is_none() => self.tail_block(&b.block),
            Expr::Paren(p) => self.tail(&p.expr),
            Expr::Group(g) => self.tail(&g.expr),
            Expr::Macro(m) => self.with_macro(&m.mac, Rules::tail),
            Expr::Return(_) => self.effect(e),
            _ => self.give(e),
        }
    }

    /// `return e;`
    fn give(&mut self, e: &Expr) -> Take<()> {
        let want = self.result.clone();
        match self.value(e, want.as_ref())? {
            Value::One(it) => {
                self.line(format!("return {};", it.text));
                Ok(())
            }
            Value::Never => Ok(()),
            Value::Several(_) => refuse(e, format!("a tuple as a function's value {OUTSIDE}")),
        }
    }

    /// `i` with its `else if`s, each block written by `each`.
    fn branches(
        &mut self,
        i: &ExprIf,
        each: &mut dyn FnMut(&mut Self, &Block) -> Take<()>,
    ) -> Take<()> {
        let c = self.operand(&i.cond, Some(&Ty::Bool))?;
        self.line(format!("if {} {{", bracketed(&c.text)));
        let (mut i, mut open) = (i, 1);
        loop {
            each(self, &i.then_branch)?;
            match i.else_branch.as_ref().map(|(_, no)| &**no) {
                None => break,
                Some(Expr::If(next)) => {
                    self.line("} else {");
                    let opened = self.lines.len();
                    let c = self.operand(&next.cond, Some(&Ty::Bool))?;
                    if self.lines.len() == opened {
                        self.lines.pop();
                        self.line(format!("}} else if {} {{", bracketed(&c.text)));
                    } else {
                        // What the condition needs first is in the `else`.
                        self.line(format!("if {} {{", bracketed(&c.text)));
                        open += 1;
                    }
                    i = next;
                }
                Some(Expr::Block(b)) if b.label.is_none() => {
                    self.line("} else {");
                    each(self, &b.block)?;
                    break;
                }
                Some(no) => return refuse(no, format!("this `else` {OUTSIDE}")),
            }
        }
        for _ in 0..open {
            self.line("}");
        }
        Ok(())
    }

    fn statement(&mut self, s: &Stmt) -> Take<()> {
        match s {
            Stmt::Local(l) => self.local(l),
            Stmt::Item(Item::Const(c)) => {
                let ty = self.ty(&c.ty)?;
                let it = self.operand(&c.expr, Some(&ty))?;
                if it.constant.is_none() {
                    return refuse(c, format!("a constant that is not a number {OUTSIDE}"));
                }
                self.define(c.ident.to_string(), Name::Value { it, mutable: false });
                Ok(())
            }
            Stmt::Expr(e, _) => self.effect(e),
            Stmt::Macro(m) => self.with_macro(&m.mac, Rules::effect),
            Stmt::Item(_) => refuse(s, format!("this item {OUTSIDE}")),
        }
    }

    /// The statements of `b`, none of which gives a value.
    fn effects(&mut self, b: &Block) -> Take<()> {
        self.scopes.push(HashMap::new());
        for s in &b.stmts {
            self.statement(s)?;
        }
        self.scopes.pop();
        Ok(())
    }

    /// An expression for what it does.
    fn effect(&mut self, e: &Expr) -> Take<()> {
        match e {
            Expr::Return(r) => match &r.expr {
                Some(v) => self.give(v),
                None => refuse(e, "a function here returns a value"),
            },
            Expr::Assign(a) => {
                let place = self.place(&a.left)?;
                let v = self.operand(&a.right, Some(&place.ty))?;
                self.line(format!("{} = {};", place.text, v.text));
                Ok(())
            }
            Expr::Binary(b) if assigning(&b.op).is_some() => {
                let place = self.place(&b.left)?;
                let op = assigning(&b.op).unwrap_or(b.op);
                let want = if shifting(&op) {
                    Some(Ty::U32)
                } else {
                    Some(place.ty.clone())
                };
                let by = self.operand(&b.right, want.as_ref())?;
                let v = self.apply(b, &op, place.clone(), by)?;
                self.line(format!("{} = {};", place.text, v.text));
                Ok(())
            }
            Expr::If(i) => self.branches(i, &mut Rules::effects),
            Expr::Block(b) if b.label.is_none() => self.effects(&b.block),
            Expr::ForLoop(f) => self.for_loop(f),
            Expr::Break(b) if b.expr.is_none() && b.label.is_none() => {
                self.line("break;");
                Ok(())
            }
            Expr::Continue(c) if c.label.is_none() => {
                self.line("continue;");
                Ok(())
            }
            Expr::While(_) | Expr::Loop(_) => refuse(
                e,
                format!("a loop here is `for` over a constant range: `while` and `loop` {OUTSIDE}"),
            ),
            _ => refuse(e, format!("this statement {OUTSIDE}")),
        }
    }

    /// What an assignment writes: a `let mut` of this function that the
    /// operand being read, if any, made itself.
    fn place(&mut self, e: &Expr) -> Take<Operand> {
        match e {
            Expr::Path(p) => {
                let name = match p.path.get_ident() {
                    Some(i) => i.to_string(),
                    None => return refuse(e, format!("assigning this {OUTSIDE}")),
                };
                match self.find(&name) {
                    Some((at, Name::Value { it, mutable: true })) => {
                        if at < self.floor {
                            return refuse(
                                e,
                                format!("`{name}` is assigned inside an expression that reads it"),
                            );
                        }
                        Ok(it)
                    }
                    _ => refuse(e, format!("`{name}` is not a `let mut` of this function")),
                }
            }
            Expr::Field(f) => {
                let base = self.place(&f.base)?;
                self.field(e, &base, &f.member)
            }
            Expr::Index(i) => {
                let base = self.place(&i.expr)?;
                self.index(e, &base, &i.index)
            }
            Expr::Paren(p) => self.place(&p.expr),
            _ => refuse(e, format!("assigning this {OUTSIDE}")),
        }
    }

    fn local(&mut self, l: &Local) -> Take<()> {
        let Some(init) = &l.init else {
            return refuse(l, "a `let` has its value here");
        };
        if init.diverge.is_some() {
            return refuse(l, format!("`let … else` {OUTSIDE}"));
        }
        let (pat, want) = match &l.pat {
            Pat::Type(t) => (&*t.pat, Some(self.ty(&t.ty)?)),
            p => (p, None),
        };
        if let (Pat::Ident(i), Expr::Closure(c)) = (pat, &*init.expr) {
            if want.is_some() || i.mutability.is_some() {
                return refuse(l, format!("this closure {OUTSIDE}"));
            }
            self.define(i.ident.to_string(), Name::Closure(c.clone()));
            return Ok(());
        }
        let v = self.value(&init.expr, want.as_ref())?;
        self.pattern(pat, v)
    }

    fn pattern(&mut self, p: &Pat, v: Value) -> Take<()> {
        match (p, v) {
            (_, Value::Never) => Ok(()),
            (Pat::Wild(_), _) => Ok(()),
            (Pat::Ident(i), Value::One(it)) if i.subpat.is_none() && i.by_ref.is_none() => {
                let word = if i.mutability.is_some() { "var" } else { "let" };
                let text = it.text.clone();
                let name = self.bind(&i.ident, it, i.mutability.is_some());
                self.line(format!("{word} {name} = {text};"));
                Ok(())
            }
            (Pat::Ident(i), Value::Several(v))
                if i.mutability.is_none() && i.subpat.is_none() && i.by_ref.is_none() =>
            {
                let v = self.held(&i.ident.to_string(), v);
                self.define(i.ident.to_string(), Name::Several(v));
                Ok(())
            }
            (Pat::Tuple(t), Value::Several(v)) if t.elems.len() == v.len() => {
                for (p, v) in t.elems.iter().zip(v) {
                    self.pattern(p, v)?;
                }
                Ok(())
            }
            (Pat::Slice(s), Value::One(it)) => {
                let Ty::Array(of, n) = &it.ty else {
                    return refuse(p, format!("this pattern {OUTSIDE}"));
                };
                if s.elems.len() as i64 != *n {
                    return refuse(p, format!("the array has {n} values"));
                }
                let whole = self.fresh("whole");
                self.line(format!("let {whole} = {};", it.text));
                for (i, p) in s.elems.iter().enumerate() {
                    let one = Operand::new(format!("{whole}[{i}u]"), (**of).clone());
                    self.pattern(p, Value::One(one))?;
                }
                Ok(())
            }
            _ => refuse(p, format!("this pattern {OUTSIDE}")),
        }
    }

    /// Each of a tuple's values under a name, so that reading it later reads
    /// what it was.
    fn held(&mut self, name: &str, v: Vec<Value>) -> Vec<Value> {
        v.into_iter()
            .map(|v| match v {
                Value::One(it) if it.constant.is_none() => {
                    let n = self.fresh(name);
                    self.line(format!("let {n} = {};", it.text));
                    Value::One(Operand::new(n, it.ty))
                }
                Value::Several(v) => Value::Several(self.held(name, v)),
                v => v,
            })
            .collect()
    }

    fn for_loop(&mut self, f: &ExprForLoop) -> Take<()> {
        const COUNT: &str = "a loop here counts from one constant to another";
        let Pat::Ident(i) = &*f.pat else {
            return refuse(&f.pat, format!("this pattern {OUTSIDE}"));
        };
        let mut range = &*f.expr;
        while let Expr::Paren(p) = range {
            range = &p.expr;
        }
        let Expr::Range(r) = range else {
            return refuse(&f.expr, COUNT);
        };
        let (Some(from), Some(to)) = (&r.start, &r.end) else {
            return refuse(r, COUNT);
        };
        if f.label.is_some() {
            return refuse(f, format!("a loop's label {OUTSIDE}"));
        }
        let (from, to) = self.pair(from, to, None)?;
        let (Some(a), Some(b)) = (from.constant, to.constant) else {
            return refuse(r, COUNT);
        };
        let end = match r.limits {
            RangeLimits::HalfOpen(_) => b,
            RangeLimits::Closed(_) => b + 1,
        };
        if end - a > LOOP_MAX {
            return refuse(
                r,
                format!("a loop here goes round at most {LOOP_MAX} times"),
            );
        }
        let ty = from.ty;
        let (_, most) = ty.range();
        if end > most {
            return refuse(r, format!("{end} is outside {}", ty.rust()));
        }
        self.scopes.push(HashMap::new());
        let n = self.bind(&i.ident, Operand::new("", ty.clone()), false);
        self.line(format!(
            "for (var {n} = {}; {n} < {}; {n} += {}) {{",
            ty.literal(a),
            ty.literal(end),
            ty.literal(1),
        ));
        self.effects(&f.body)?;
        self.line("}");
        self.scopes.pop();
        Ok(())
    }

    // ── Values ───────────────────────────────────────────────────────────

    /// `e` as one value of the type wanted.
    fn operand(&mut self, e: &Expr, want: Option<&Ty>) -> Take<Operand> {
        let it = match self.value(e, want)? {
            Value::One(it) => it,
            Value::Several(_) => return refuse(e, format!("a tuple here {OUTSIDE}")),
            Value::Never => return refuse(e, format!("`return` inside an expression {OUTSIDE}")),
        };
        if let Some(want) = want.filter(|w| **w != it.ty) {
            return refuse(
                e,
                format!("this is {} where {} is wanted", it.ty.rust(), want.rust()),
            );
        }
        Ok(it)
    }

    /// Two operands of one type, either of which may give it to the other.
    fn pair(&mut self, a: &Expr, b: &Expr, want: Option<&Ty>) -> Take<(Operand, Operand)> {
        if want.is_none() && untyped(a) {
            let b = self.operand(b, None)?;
            let a = self.operand(a, Some(&b.ty))?;
            return Ok((a, b));
        }
        let a = self.operand(a, want)?;
        let b = self.operand(b, Some(&a.ty))?;
        Ok((a, b))
    }

    fn value(&mut self, e: &Expr, want: Option<&Ty>) -> Take<Value> {
        let one = |it: Operand| Ok(Value::One(it));
        match e {
            Expr::Paren(p) => self.value(&p.expr, want),
            Expr::Group(g) => self.value(&g.expr, want),
            Expr::Reference(r) if r.mutability.is_none() => self.value(&r.expr, want),
            Expr::Lit(l) => one(literal(e, &l.lit, want)?),
            Expr::Path(p) if p.qself.is_none() => match p.path.get_ident() {
                Some(i) => self.named(e, &i.to_string(), want),
                None => refuse(e, format!("this name {OUTSIDE}")),
            },
            Expr::Unary(u) => one(self.unary(e, &u.op, &u.expr, want)?),
            Expr::Cast(c) => {
                let to = self.ty(&c.ty)?;
                let want = untyped(&c.expr).then_some(&to);
                let it = self.operand(&c.expr, want)?;
                one(convert(e, it, &to)?)
            }
            Expr::Binary(b) => one(self.binary(b, want)?),
            Expr::Field(f) => match self.value(&f.base, None)? {
                Value::One(base) => one(self.field(e, &base, &f.member)?),
                Value::Several(v) => match &f.member {
                    Member::Unnamed(i) if (i.index as usize) < v.len() => {
                        Ok(v[i.index as usize].clone())
                    }
                    _ => refuse(e, "no such part of the tuple"),
                },
                Value::Never => Ok(Value::Never),
            },
            Expr::Index(i) => {
                let base = self.operand(&i.expr, None)?;
                one(self.index(e, &base, &i.index)?)
            }
            Expr::Tuple(t) => Ok(Value::Several(
                t.elems
                    .iter()
                    .map(|e| self.value(e, None))
                    .collect::<Take<_>>()?,
            )),
            Expr::Array(a) => {
                let of = match want {
                    Some(Ty::Array(t, _)) => Some((**t).clone()),
                    _ => match a.elems.iter().find(|e| !untyped(e)) {
                        Some(e) => Some(self.type_of(e)?),
                        None => None,
                    },
                };
                let v = a
                    .elems
                    .iter()
                    .map(|e| self.operand(e, of.as_ref()))
                    .collect::<Take<Vec<_>>>()?;
                let Some(of) = v.first().map(|v| v.ty.clone()) else {
                    return refuse(e, "an array here holds 1 to 256 values");
                };
                let ty = Ty::Array(Box::new(of), v.len() as i64);
                one(Operand::new(format!("{}({})", ty.wgsl(), texts(&v)), ty))
            }
            Expr::Struct(s) => {
                let Some(name) = s.path.get_ident().map(ToString::to_string) else {
                    return refuse(e, format!("this record {OUTSIDE}"));
                };
                let Some(fields) = self.records.get(&name).cloned() else {
                    return refuse(e, format!("the record `{name}` is not of this file"));
                };
                if s.rest.is_some() {
                    return refuse(e, format!("`..` in a record {OUTSIDE}"));
                }
                // In the order written, which is Rust's; in the order
                // declared, which is WGSL's.
                let mut given = HashMap::new();
                for f in &s.fields {
                    let Member::Named(m) = &f.member else {
                        return refuse(f, format!("this field {OUTSIDE}"));
                    };
                    let Some((n, t)) = fields.iter().find(|(n, _)| m == n) else {
                        return refuse(f, format!("`{name}` has no field `{m}`"));
                    };
                    given.insert(n.clone(), self.operand(&f.expr, Some(t))?);
                }
                let v: Vec<Operand> = fields.iter().filter_map(|(n, _)| given.remove(n)).collect();
                one(Operand::new(
                    format!("{name}({})", texts(&v)),
                    Ty::Record(name),
                ))
            }
            Expr::Return(_) => {
                self.effect(e)?;
                Ok(Value::Never)
            }
            Expr::Block(b) if b.label.is_none() => self.operand_block(&b.block, want),
            Expr::If(i) => self.choice(i, want),
            Expr::Macro(m) => {
                let want = want.cloned();
                self.with_macro(&m.mac, |s, e| s.value(e, want.as_ref()))
            }
            Expr::Call(c) => self.call(c, want),
            Expr::MethodCall(m) => one(self.method(m, want)?),
            _ => refuse(e, format!("this expression {OUTSIDE}")),
        }
    }

    /// The type of `e`, written nowhere.
    fn type_of(&mut self, e: &Expr) -> Take<Ty> {
        let (lines, given) = (self.lines.len(), self.given.clone());
        let ty = self.operand(e, None)?.ty;
        self.lines.truncate(lines);
        self.given = given;
        Ok(ty)
    }

    fn named(&mut self, at: &Expr, name: &str, want: Option<&Ty>) -> Take<Value> {
        match self.find(name) {
            Some((_, Name::Value { it, .. })) => Ok(Value::One(it)),
            Some((_, Name::Several(v))) => Ok(Value::Several(v)),
            Some((_, Name::Closure(_))) => refuse(at, format!("a closure as a value {OUTSIDE}")),
            Some((_, Name::Argument(e, depth))) => self.in_scopes(depth, |s| s.value(&e, want)),
            None => match self.consts.get(name) {
                Some(c) => Ok(Value::One(c.clone())),
                None => refuse(at, format!("`{name}` is not of this file")),
            },
        }
    }

    /// `f` with only the first `depth` scopes in sight, then the rest again.
    fn in_scopes<T>(&mut self, depth: usize, f: impl FnOnce(&mut Self) -> Take<T>) -> Take<T> {
        let hidden = self.scopes.split_off(depth);
        let r = f(self);
        self.scopes.truncate(depth);
        self.scopes.extend(hidden);
        r
    }

    /// A block as an operand: its statements go before the expression it
    /// stands in, so it may assign nothing that expression could read.
    fn operand_block(&mut self, b: &Block, want: Option<&Ty>) -> Take<Value> {
        let floor = std::mem::replace(&mut self.floor, self.scopes.len());
        self.scopes.push(HashMap::new());
        let r = self.block_value(b, want);
        self.scopes.pop();
        self.floor = floor;
        r
    }

    fn block_value(&mut self, b: &Block, want: Option<&Ty>) -> Take<Value> {
        let Some((last, before)) = b.stmts.split_last() else {
            return refuse(b, "a block that gives nothing where a value is wanted");
        };
        for s in before {
            self.statement(s)?;
        }
        match last {
            Stmt::Expr(Expr::Return(_), _) => {
                self.statement(last)?;
                Ok(Value::Never)
            }
            Stmt::Expr(e, None) => self.value(e, want),
            Stmt::Macro(m) if m.semi_token.is_none() => {
                let want = want.cloned();
                self.with_macro(&m.mac, |s, e| s.value(e, want.as_ref()))
            }
            _ => refuse(last, "a block that gives nothing where a value is wanted"),
        }
    }

    /// `if` as a value: variables set in each branch.
    fn choice(&mut self, i: &ExprIf, want: Option<&Ty>) -> Take<Value> {
        closed(i)?;
        let before = self.lines.len();
        let mut into = Value::Never;
        self.branches(i, &mut |s, b| {
            // The first branch to give a value gives the rest their type.
            let given = match &into {
                Value::One(it) => Some(it.ty.clone()),
                _ => None,
            };
            let v = s.operand_block(b, want.or(given.as_ref()))?;
            if let (Value::Never, Value::One(_) | Value::Several(_)) = (&into, &v) {
                let mut unset = vec![];
                into = s.unset(&v, &mut unset);
                s.lines.splice(before..before, unset);
            }
            s.set(i, &into, v)
        })?;
        Ok(into)
    }

    /// A variable for each value of `model`, declared by the lines added to
    /// `unset`.
    fn unset(&mut self, model: &Value, unset: &mut Vec<String>) -> Value {
        match model {
            Value::Never => Value::Never,
            Value::One(it) => {
                let n = self.fresh("chosen");
                unset.push(format!("var {n}: {};", it.ty.wgsl()));
                Value::One(Operand::new(n, it.ty.clone()))
            }
            Value::Several(v) => Value::Several(v.iter().map(|v| self.unset(v, unset)).collect()),
        }
    }

    fn set(&mut self, at: &ExprIf, into: &Value, v: Value) -> Take<()> {
        match (into, v) {
            (_, Value::Never) => Ok(()),
            (Value::One(n), Value::One(v)) if n.ty == v.ty => {
                self.line(format!("{} = {};", n.text, v.text));
                Ok(())
            }
            (Value::Several(n), Value::Several(v)) if n.len() == v.len() => {
                for (n, v) in n.iter().zip(v) {
                    self.set(at, n, v)?;
                }
                Ok(())
            }
            _ => refuse(at, "the two branches give different types"),
        }
    }

    fn field(&mut self, at: &Expr, base: &Operand, member: &Member) -> Take<Operand> {
        let (Ty::Record(name), Member::Named(m)) = (&base.ty, member) else {
            return refuse(at, format!("this field {OUTSIDE}"));
        };
        let field = self.records[name].iter().find(|(n, _)| m == n);
        match field {
            Some((n, t)) => Ok(Operand::new(format!("{}.{n}", base.text), t.clone())),
            None => refuse(at, format!("`{name}` has no field `{m}`")),
        }
    }

    fn index(&mut self, at: &Expr, base: &Operand, by: &Expr) -> Take<Operand> {
        let Ty::Array(of, n) = &base.ty else {
            return refuse(at, format!("indexing {} {OUTSIDE}", base.ty.rust()));
        };
        let by = self.operand(by, Some(&Ty::Index))?;
        let k = match by.constant {
            Some(k) if k < *n => format!("{k}u"),
            Some(k) => return refuse(at, format!("{k} is past the {n} values")),
            None => format!("min({}, {}u)", by.text, n - 1),
        };
        let base = if by.constant.is_none() && !base.ty.vector() {
            // An array is indexed by a value only where it is stored.
            let n = self.fresh("stored");
            self.line(format!("var {n} = {};", base.text));
            n
        } else {
            base.text.clone()
        };
        Ok(Operand::new(format!("{base}[{k}]"), (**of).clone()))
    }

    // ── Operators ────────────────────────────────────────────────────────

    fn unary(&mut self, at: &Expr, op: &UnOp, e: &Expr, want: Option<&Ty>) -> Take<Operand> {
        if let (UnOp::Neg(_), Expr::Lit(l)) = (op, e) {
            // The least value has no positive form to negate.
            if let Lit::Int(i) = &l.lit {
                let ty = literal_type(at, i.suffix(), want)?;
                let v = i.base10_parse::<i64>().unwrap_or(i64::MAX);
                return constant(at, -v, &ty);
            }
        }
        let it = self.operand(e, want)?;
        match op {
            UnOp::Neg(_) if it.ty == Ty::I32 => match it.constant {
                Some(v) => constant(at, -v, &Ty::I32),
                None => Ok(Operand::new(format!("(-{})", it.text), Ty::I32)),
            },
            UnOp::Not(_) if it.ty == Ty::Bool => {
                Ok(Operand::new(format!("(!{})", it.text), Ty::Bool))
            }
            UnOp::Not(_) if matches!(it.ty, Ty::U32 | Ty::I32) => {
                Ok(Operand::new(format!("(~{})", it.text), it.ty))
            }
            UnOp::Deref(_) => Ok(it),
            _ => refuse(at, format!("this operator on {} {OUTSIDE}", it.ty.rust())),
        }
    }

    fn binary(&mut self, b: &syn::ExprBinary, want: Option<&Ty>) -> Take<Operand> {
        match b.op {
            BinOp::And(_) | BinOp::Or(_) => {
                let l = self.operand(&b.left, Some(&Ty::Bool))?;
                let before = self.lines.len();
                let r = self.operand(&b.right, Some(&Ty::Bool))?;
                if self.lines.len() != before {
                    return refuse(
                        &b.right,
                        "what follows `&&` or `||` runs only sometimes: give it a name first",
                    );
                }
                let op = if matches!(b.op, BinOp::And(_)) {
                    "&&"
                } else {
                    "||"
                };
                Ok(Operand::new(
                    format!("({} {op} {})", l.text, r.text),
                    Ty::Bool,
                ))
            }
            op if shifting(&op) => {
                let l = self.operand(&b.left, want)?;
                let by = if untyped(&b.right) {
                    self.operand(&b.right, Some(&Ty::U32))?
                } else {
                    self.operand(&b.right, None)?
                };
                self.apply(b, &op, l, by)
            }
            op => {
                let compares = comparison(&op).is_some();
                let want = want.filter(|_| !compares);
                let (l, r) = self.pair(&b.left, &b.right, want)?;
                self.apply(b, &op, l, r)
            }
        }
    }

    /// `l op r`, both read.
    fn apply(&mut self, at: &impl Spanned, op: &BinOp, l: Operand, r: Operand) -> Take<Operand> {
        if let Some(sign) = comparison(op) {
            if !(l.ty.integer() || (l.ty == Ty::Bool && matches!(sign, "==" | "!="))) {
                return refuse(at, format!("comparing {} {OUTSIDE}", l.ty.rust()));
            }
            return Ok(Operand::new(
                format!("({} {sign} {})", l.text, r.text),
                Ty::Bool,
            ));
        }
        let ty = l.ty.clone();
        let whole = matches!(ty, Ty::U32 | Ty::I32);
        let bits = matches!(op, BinOp::BitAnd(_) | BinOp::BitOr(_) | BinOp::BitXor(_));
        let taken = whole || (bits && ty == Ty::Bool);
        if !taken {
            return refuse(at, format!("arithmetic on {} {OUTSIDE}", ty.rust()));
        }
        if shifting(op) {
            let left = matches!(op, BinOp::Shl(_));
            let by = match r.constant {
                Some(k @ 0..=31) => {
                    if let Some(v) = l.constant {
                        let v = if !left {
                            v >> k
                        } else if ty == Ty::I32 {
                            i64::from((v << k) as i32)
                        } else {
                            i64::from((v << k) as u32)
                        };
                        return Ok(Operand::constant(v, ty));
                    }
                    format!("{k}u")
                }
                Some(k) => return refuse(at, format!("a shift by {k} of 32 bits")),
                None if r.ty == Ty::I32 => format!("(u32({}) & 31u)", r.text),
                None if r.ty.integer() => format!("({} & 31u)", r.text),
                None => return refuse(at, format!("a shift by {} {OUTSIDE}", r.ty.rust())),
            };
            let sign = if left { "<<" } else { ">>" };
            return Ok(Operand::new(format!("({} {sign} {by})", l.text), ty));
        }
        let divides = matches!(op, BinOp::Div(_) | BinOp::Rem(_));
        if divides && r.constant.is_none_or(|v| v <= 0) {
            return refuse(
                at,
                "a divisor is a constant above 0 here, or `checked_div` with what its absence gives",
            );
        }
        if let (Some(a), Some(b)) = (l.constant, r.constant) {
            let v = match op {
                BinOp::Add(_) => a + b,
                BinOp::Sub(_) => a - b,
                BinOp::Mul(_) => a.saturating_mul(b),
                BinOp::Div(_) => a / b,
                BinOp::Rem(_) => a % b,
                BinOp::BitAnd(_) => a & b,
                BinOp::BitOr(_) => a | b,
                BinOp::BitXor(_) => a ^ b,
                _ => return refuse(at, format!("this operator {OUTSIDE}")),
            };
            return constant(at, v, &ty);
        }
        let sign = match op {
            BinOp::Add(_) => "+",
            BinOp::Sub(_) => "-",
            BinOp::Mul(_) => "*",
            BinOp::Div(_) => "/",
            BinOp::Rem(_) => "%",
            BinOp::BitAnd(_) => "&",
            BinOp::BitOr(_) => "|",
            BinOp::BitXor(_) => "^",
            _ => return refuse(at, format!("this operator {OUTSIDE}")),
        };
        Ok(Operand::new(format!("({} {sign} {})", l.text, r.text), ty))
    }

    // ── Calls ────────────────────────────────────────────────────────────

    fn call(&mut self, c: &ExprCall, want: Option<&Ty>) -> Take<Value> {
        let Expr::Path(p) = &*c.func else {
            return refuse(c, format!("this call {OUTSIDE}"));
        };
        // `<i32>::from(v)` and `i32::from(v)`.
        let converts = |s: &Self, t: &Type| -> Take<Option<Ty>> {
            match p.path.segments.last() {
                Some(l) if l.ident == "from" => Ok(Some(s.ty(t)?)),
                _ => Ok(None),
            }
        };
        let to = match (&p.qself, p.path.segments.len()) {
            (Some(q), 1) => converts(self, &q.ty)?,
            (None, 2) => {
                let t = &p.path.segments[0].ident;
                converts(self, &syn::parse_quote!(#t))?
            }
            _ => None,
        };
        if let Some(to) = to {
            let [v] = args(c, &c.args)?;
            let it = self.operand(v, None)?;
            let widens = it.ty == to || (it.ty == Ty::Bool && to.integer());
            if !widens {
                return refuse(c, format!("{} from {} {OUTSIDE}", to.rust(), it.ty.rust()));
            }
            return Ok(Value::One(convert(c, it, &to)?));
        }
        let Some(name) = p.path.get_ident().filter(|_| p.qself.is_none()) else {
            return refuse(c, format!("this call {OUTSIDE}"));
        };
        let name = name.to_string();
        if let Some((at, Name::Closure(closure))) = self.find(&name) {
            return self.closure(c, &closure, at + 1, want);
        }
        let Some(f) = self.functions.get(&name).cloned() else {
            return refuse(c, format!("`{name}` is not a function of this file"));
        };
        if f.params.len() != c.args.len() {
            return refuse(c, format!("`{name}` takes {} values", f.params.len()));
        }
        let line = c.span().start().line;
        self.calls
            .entry(self.here.clone())
            .or_default()
            .push((name.clone(), line));
        let v = c
            .args
            .iter()
            .zip(&f.params)
            .map(|(a, t)| self.operand(a, Some(t)))
            .collect::<Take<Vec<_>>>()?;
        Ok(Value::One(Operand::new(
            format!("{name}({})", texts(&v)),
            f.result,
        )))
    }

    /// A closure written out where it is called, its body in sight of the
    /// `depth` scopes it was made in.
    fn closure(
        &mut self,
        at: &ExprCall,
        c: &ExprClosure,
        depth: usize,
        want: Option<&Ty>,
    ) -> Take<Value> {
        if c.inputs.len() != at.args.len() {
            return refuse(at, format!("the closure takes {} values", c.inputs.len()));
        }
        let mut given = vec![];
        for (p, a) in c.inputs.iter().zip(&at.args) {
            let Pat::Type(t) = p else {
                return refuse(p, "a closure's parameter states its type here");
            };
            let Pat::Ident(i) = &*t.pat else {
                return refuse(p, format!("this pattern {OUTSIDE}"));
            };
            let ty = self.ty(&t.ty)?;
            let mut it = self.operand(a, Some(&ty))?;
            if it.constant.is_none() {
                let n = self.fresh(&i.ident.to_string());
                self.line(format!("let {n} = {};", it.text));
                it = Operand::new(n, ty);
            }
            given.push((i.ident.to_string(), it));
        }
        let floor = std::mem::replace(&mut self.floor, usize::MAX);
        let r = self.in_scopes(depth, |s| {
            s.scopes.push(HashMap::new());
            for (n, it) in given {
                s.define(n, Name::Value { it, mutable: false });
            }
            if let Expr::Block(_) = &*c.body {
                return refuse(c, "a closure here is one expression");
            }
            s.value(&c.body, want)
        });
        self.floor = floor;
        r
    }

    fn method(&mut self, m: &ExprMethodCall, want: Option<&Ty>) -> Take<Operand> {
        let name = m.method.to_string();
        if name == "unwrap_or" {
            if let Expr::MethodCall(d) = &*m.receiver {
                if d.method == "checked_div" {
                    let ([by], [or]) = (args(d, &d.args)?, args(m, &m.args)?);
                    let (n, d) = self.pair(&d.receiver, by, want)?;
                    let or = self.operand(or, Some(&n.ty))?;
                    let ty = match n.ty {
                        Ty::U32 => "u32",
                        Ty::I32 => "i32",
                        _ => return refuse(m, format!("dividing {} {OUTSIDE}", n.ty.rust())),
                    };
                    self.divides.insert(ty);
                    return Ok(Operand::new(
                        format!("checked_div_{ty}({})", texts(&[n.clone(), d, or])),
                        n.ty,
                    ));
                }
            }
        }
        match name.as_str() {
            "min" | "max" => {
                let [other] = args(m, &m.args)?;
                let (a, b) = self.pair(&m.receiver, other, want)?;
                if !a.ty.integer() {
                    return refuse(m, format!("`{name}` of {} {OUTSIDE}", a.ty.rust()));
                }
                let ty = a.ty.clone();
                if let (Some(x), Some(y)) = (a.constant, b.constant) {
                    let v = if name == "min" { x.min(y) } else { x.max(y) };
                    return Ok(Operand::constant(v, ty));
                }
                Ok(Operand::new(format!("{name}({}, {})", a.text, b.text), ty))
            }
            "clamp" => {
                let [lo, hi] = args(m, &m.args)?;
                let v = self.operand(&m.receiver, want.filter(|_| untyped(&m.receiver)))?;
                if !v.ty.integer() {
                    return refuse(m, format!("`clamp` of {} {OUTSIDE}", v.ty.rust()));
                }
                let lo = self.operand(lo, Some(&v.ty))?;
                let hi = self.operand(hi, Some(&v.ty))?;
                match (lo.constant, hi.constant) {
                    (Some(a), Some(b)) if a <= b => {}
                    _ => return refuse(m, "`clamp` is between two constants in order here"),
                }
                Ok(Operand::new(
                    format!("clamp({}, {}, {})", v.text, lo.text, hi.text),
                    v.ty,
                ))
            }
            _ => refuse(&m.method, format!("the method `{name}` {OUTSIDE}")),
        }
    }

    // ── Macros ───────────────────────────────────────────────────────────

    /// `f` on what a macro of this file writes out.
    fn with_macro<T>(&mut self, m: &Macro, f: impl FnOnce(&mut Self, &Expr) -> Take<T>) -> Take<T> {
        let name = match m.path.get_ident() {
            Some(i) => i.to_string(),
            None => return refuse(m, format!("this macro {OUTSIDE}")),
        };
        if self.open_macros.contains(&name) {
            return refuse(m, format!("`{name}!` writes itself out"));
        }
        let Some(arm) = self.macros.get(&name) else {
            return refuse(m, format!("the macro `{name}!` {OUTSIDE}"));
        };
        let given = split(&m.tokens);
        if given.len() != arm.params.len() {
            return refuse(m, format!("`{name}!` takes {} values", arm.params.len()));
        }
        let mut with = HashMap::new();
        let mut names = HashMap::new();
        for ((p, kind), t) in arm.params.iter().zip(given) {
            if kind != "expr" {
                with.insert(p.clone(), t);
                continue;
            }
            // Read where the macro was called: the names it was written
            // with are not the macro's.
            let e: Expr = parse2(t).or_else(|e| refuse(m, format!("`{name}!`: {e}")))?;
            let stand_in = format!("macro_{name}_{p}");
            let ident = Ident::new(&stand_in, m.span());
            with.insert(p.clone(), TokenTree::Ident(ident).into());
            names.insert(stand_in, Name::Argument(e, self.scopes.len()));
        }
        let body = substitute(arm.body.clone(), &with);
        let e: Expr = parse2(body).or_else(|e| refuse(m, format!("`{name}!`: {e}")))?;
        self.open_macros.push(name);
        self.scopes.push(names);
        let r = f(self, &e);
        self.scopes.pop();
        self.open_macros.pop();
        r
    }
}

// ── Pieces ───────────────────────────────────────────────────────────────

/// The attributes that say nothing about what an item is.
fn attributes(attrs: &[syn::Attribute]) -> Take<()> {
    for a in attrs {
        let known = ["doc", "derive", "inline", "allow"];
        if !known.iter().any(|k| a.path().is_ident(k)) {
            return refuse(a, format!("this attribute {OUTSIDE}"));
        }
    }
    Ok(())
}

fn literal_type(at: &Expr, suffix: &str, want: Option<&Ty>) -> Take<Ty> {
    match (suffix, want) {
        ("u32", _) => Ok(Ty::U32),
        ("i32", _) => Ok(Ty::I32),
        ("usize", _) => Ok(Ty::Index),
        ("", Some(t)) if t.integer() => Ok(t.clone()),
        ("", None) => refuse(at, "nothing beside this number says its type: state it"),
        ("", Some(t)) => refuse(at, format!("a number where {} is wanted", t.rust())),
        (s, _) => refuse(at, format!("the type `{s}` {OUTSIDE}")),
    }
}

fn literal(at: &Expr, l: &Lit, want: Option<&Ty>) -> Take<Operand> {
    match l {
        Lit::Int(i) => {
            let ty = literal_type(at, i.suffix(), want)?;
            constant(at, i.base10_parse::<i64>().unwrap_or(i64::MAX), &ty)
        }
        Lit::Bool(b) => Ok(Operand::new(b.value.to_string(), Ty::Bool)),
        _ => refuse(at, format!("this literal {OUTSIDE}")),
    }
}

/// The constant `v`, which must be of the type.
fn constant(at: &impl Spanned, v: i64, ty: &Ty) -> Take<Operand> {
    let (least, most) = ty.range();
    if v < least || v > most {
        return refuse(at, format!("{v} is outside {}", ty.rust()));
    }
    Ok(Operand::constant(v, ty.clone()))
}

/// Refuse an `if` that gives a value on some ways through it only.
fn closed(i: &ExprIf) -> Take<()> {
    let mut last = i;
    while let Some((_, no)) = &last.else_branch {
        match &**no {
            Expr::If(next) => last = next,
            _ => return Ok(()),
        }
    }
    refuse(i, "an `if` that gives a value has an `else`")
}

/// Whether nothing in `e` states a type: a number, or arithmetic on some.
fn untyped(e: &Expr) -> bool {
    match e {
        Expr::Lit(l) => matches!(&l.lit, Lit::Int(i) if i.suffix().is_empty()),
        Expr::Paren(p) => untyped(&p.expr),
        Expr::Group(g) => untyped(&g.expr),
        Expr::Unary(u) => untyped(&u.expr),
        Expr::Binary(b) => untyped(&b.left) && (shifting(&b.op) || untyped(&b.right)),
        _ => false,
    }
}

/// `v as to`: the same 32 bits, or a `bool` as 0 or 1.
fn convert(at: &impl Spanned, v: Operand, to: &Ty) -> Take<Operand> {
    if v.ty == *to {
        return Ok(v);
    }
    if !to.integer() || !(v.ty.integer() || v.ty == Ty::Bool) {
        return refuse(at, format!("{} as {} {OUTSIDE}", v.ty.rust(), to.rust()));
    }
    if *to == Ty::Index && v.ty == Ty::I32 {
        // In Rust a negative one is a vast index, not a 32-bit one.
        return refuse(at, "an index is made from a u32 here");
    }
    if let Some(c) = v.constant {
        let c = if *to == Ty::I32 {
            i64::from(c as i32)
        } else {
            i64::from(c as u32)
        };
        return Ok(Operand::constant(c, to.clone()));
    }
    if v.ty.wgsl() == to.wgsl() {
        return Ok(Operand::new(v.text, to.clone()));
    }
    Ok(Operand::new(
        format!("{}({})", to.wgsl(), v.text),
        to.clone(),
    ))
}

fn comparison(op: &BinOp) -> Option<&'static str> {
    Some(match op {
        BinOp::Eq(_) => "==",
        BinOp::Ne(_) => "!=",
        BinOp::Lt(_) => "<",
        BinOp::Le(_) => "<=",
        BinOp::Gt(_) => ">",
        BinOp::Ge(_) => ">=",
        _ => return None,
    })
}

fn shifting(op: &BinOp) -> bool {
    matches!(op, BinOp::Shl(_) | BinOp::Shr(_))
}

/// The operator of `a op= b`.
fn assigning(op: &BinOp) -> Option<BinOp> {
    let at = op.span();
    Some(match op {
        BinOp::AddAssign(_) => BinOp::Add(Token![+](at)),
        BinOp::SubAssign(_) => BinOp::Sub(Token![-](at)),
        BinOp::MulAssign(_) => BinOp::Mul(Token![*](at)),
        BinOp::DivAssign(_) => BinOp::Div(Token![/](at)),
        BinOp::RemAssign(_) => BinOp::Rem(Token![%](at)),
        BinOp::BitAndAssign(_) => BinOp::BitAnd(Token![&](at)),
        BinOp::BitOrAssign(_) => BinOp::BitOr(Token![|](at)),
        BinOp::BitXorAssign(_) => BinOp::BitXor(Token![^](at)),
        BinOp::ShlAssign(_) => BinOp::Shl(Token![<<]([at, at])),
        BinOp::ShrAssign(_) => BinOp::Shr(Token![>>]([at, at])),
        _ => return None,
    })
}

fn texts(v: &[Operand]) -> String {
    v.iter()
        .map(|v| v.text.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn bracketed(text: &str) -> String {
    if text.starts_with('(') {
        text.into()
    } else {
        format!("({text})")
    }
}

/// Exactly `N` arguments.
fn args<'a, const N: usize>(
    at: &impl Spanned,
    v: &'a Punctuated<Expr, Token![,]>,
) -> Take<[&'a Expr; N]> {
    match v.iter().collect::<Vec<_>>().try_into() {
        Ok(v) => Ok(v),
        Err(_) => refuse(at, format!("this takes {N} values")),
    }
}

/// `n.checked_div(d).unwrap_or(or)`.
fn checked_div(ty: &str) -> String {
    let never = if ty == "i32" {
        "d == 0i || (d == -1i && n == i32(-2147483648))"
    } else {
        "d == 0u"
    };
    format!(
        "\nfn checked_div_{ty}(n: {ty}, d: {ty}, or_else: {ty}) -> {ty} {{\n    \
         if ({never}) {{\n        return or_else;\n    }}\n    return n / d;\n}}\n"
    )
}

/// The parameters and the body of `macro_rules!` with one arm whose pattern
/// is parameters between commas.
fn one_arm(m: &Macro) -> Take<OneArm> {
    let v: Vec<TokenTree> = m.tokens.clone().into_iter().collect();
    // ( pattern ) = > { body } and the `;` that may follow.
    let (Some(TokenTree::Group(pattern)), Some(TokenTree::Group(body)), true) =
        (v.first(), v.get(3), v.len() <= 5)
    else {
        return refuse(m, format!("a macro of more than one arm {OUTSIDE}"));
    };
    let mut params = vec![];
    for p in split(&pattern.stream()) {
        let p: Vec<TokenTree> = p.into_iter().collect();
        match p.as_slice() {
            [TokenTree::Punct(dollar), TokenTree::Ident(name), TokenTree::Punct(colon), TokenTree::Ident(kind)]
                if dollar.as_char() == '$' && colon.as_char() == ':' =>
            {
                params.push((name.to_string(), kind.to_string()));
            }
            _ => return refuse(m, format!("this macro's pattern {OUTSIDE}")),
        }
    }
    Ok(OneArm {
        params,
        body: body.stream(),
    })
}

/// Tokens between commas. A closing comma ends the last and starts none.
fn split(t: &TokenStream) -> Vec<TokenStream> {
    let mut out: Vec<Vec<TokenTree>> = vec![vec![]];
    for t in t.clone() {
        match &t {
            TokenTree::Punct(p) if p.as_char() == ',' => out.push(vec![]),
            _ => {
                if let Some(last) = out.last_mut() {
                    last.push(t);
                }
            }
        }
    }
    out.retain(|v| !v.is_empty());
    out.into_iter().map(TokenStream::from_iter).collect()
}

/// `t` with each `$name` replaced.
fn substitute(t: TokenStream, with: &HashMap<String, TokenStream>) -> TokenStream {
    let mut out = TokenStream::new();
    let mut it = t.into_iter().peekable();
    while let Some(t) = it.next() {
        match t {
            TokenTree::Punct(p) if p.as_char() == '$' => {
                let name = match it.peek() {
                    Some(TokenTree::Ident(n)) => with.get(&n.to_string()),
                    _ => None,
                };
                match name {
                    Some(t) => {
                        out.extend(t.clone());
                        it.next();
                    }
                    None => out.extend([TokenTree::Punct(p)]),
                }
            }
            TokenTree::Group(g) => {
                let span: Span = g.span();
                let mut g = Group::new(g.delimiter(), substitute(g.stream(), with));
                g.set_span(span);
                out.extend([TokenTree::Group(g)]);
            }
            t => out.extend([t]),
        }
    }
    out
}

/// WGSL's keywords and reserved words, then the types and functions a
/// translation uses by name and the names it makes itself.
const RESERVED: &str = "\
    alias break case const const_assert continue continuing default diagnostic \
    discard else enable false fn for if let loop override requires return \
    struct switch true var while \
    NULL Self abstract active alignas alignof as asm asm_fragment async \
    attribute auto await become cast catch class co_await co_return co_yield \
    coherent column_major common compile compile_fragment concept const_cast \
    consteval constexpr constinit crate debugger decltype delete demote \
    demote_to_helper do dynamic_cast enum explicit export extends extern \
    external fallthrough filter final finally friend from fxgroup get goto \
    groupshared highp impl implements import inline instanceof interface \
    layout lowp macro macro_rules match mediump meta mod module move mut \
    mutable namespace new nil noexcept noinline nointerpolation non_coherent \
    noncoherent noperspective null nullptr of operator package packoffset \
    partial pass patch pixelfragment precise precision premerge priv protected \
    pub public readonly ref regardless register reinterpret_cast require \
    resource restrict self set shared sizeof smooth snorm static static_assert \
    static_cast std subroutine super target template this thread_local throw \
    trait try type typedef typeid typename typeof union unless unorm unsafe \
    unsized use using varying virtual volatile wgsl where with writeonly yield \
    array bool checked_div_i32 checked_div_u32 clamp i32 max min u32 vec2 vec3 \
    vec4 ";

fn reserved(name: &str) -> bool {
    RESERVED.split_whitespace().any(|w| w == name)
}
