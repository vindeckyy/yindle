//! Linear-time Thompson NFA ERE engine for `mime.types` `regex(off, "pat")` rules.
//!
//! Supports `^`, `$`, `.`, `[...]` / `[^...]` (with ranges, escapes, and POSIX
//! character classes like `[:space:]`), `(...)` grouping, `|` alternation,
//! `*`/`+`/`?`/`{m,n}` quantifiers, and `\` escapes.
//! Guaranteed O(|pattern| * |text|) execution — immune to catastrophic backtracking.

const MAX_STATES: usize = 2048;
const MAX_DEPTH: usize = 32;
const MAX_AST_NODES: usize = MAX_STATES * 2;

#[derive(Debug, Clone)]
enum Inst {
    Char(char),
    Any,
    Class {
        ranges: Vec<(char, char)>,
        neg: bool,
    },
    Start,
    End,
    Jmp(usize),
    Split(usize, usize),
    Match,
}

#[derive(Debug, Clone)]
enum Ast {
    Empty,
    Char(char),
    Any,
    Class {
        ranges: Vec<(char, char)>,
        neg: bool,
    },
    Start,
    End,
    Seq(Vec<Ast>),
    Alt(Vec<Ast>),
    Star(Box<Ast>),
    Plus(Box<Ast>),
    Quest(Box<Ast>),
}

impl Drop for Ast {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        let take_children = |node: &mut Ast, stack: &mut Vec<Ast>| match node {
            Ast::Seq(items) | Ast::Alt(items) => {
                stack.extend(std::mem::take(items));
            }
            Ast::Star(inner) | Ast::Plus(inner) | Ast::Quest(inner) => {
                let child = std::mem::replace(inner.as_mut(), Ast::Empty);
                stack.push(child);
            }
            Ast::Empty | Ast::Char(_) | Ast::Any | Ast::Class { .. } | Ast::Start | Ast::End => {}
        };
        take_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            take_children(&mut node, &mut stack);
        }
    }
}

fn count_ast_nodes(ast: &Ast) -> usize {
    let mut total = 0usize;
    let mut stack = vec![ast];
    while let Some(node) = stack.pop() {
        total = total.saturating_add(1);
        match node {
            Ast::Seq(items) | Ast::Alt(items) => stack.extend(items.iter()),
            Ast::Star(inner) | Ast::Plus(inner) | Ast::Quest(inner) => stack.push(inner),
            Ast::Empty | Ast::Char(_) | Ast::Any | Ast::Class { .. } | Ast::Start | Ast::End => {}
        }
    }
    total
}

/// Match ERE `pat` against `text` (POSIX `regexec` semantics: unanchored unless
/// `^` is present). Malformed or overly complex patterns fail closed (`false`).
#[must_use]
pub(crate) fn regex_match(pat: &str, text: &str) -> bool {
    let chars: Vec<char> = pat.chars().collect();
    let mut parser = Parser {
        chars: &chars,
        pos: 0,
        nodes: 0,
    };
    let Some(ast) = parser.parse_alt(0) else {
        return false;
    };
    if parser.pos != chars.len() {
        return false;
    }
    let mut prog = Vec::new();
    // Unanchored prefix: `.*?` — `Start` (`^`) naturally restricts matching to pos 0.
    prog.push(Inst::Split(3, 1));
    prog.push(Inst::Any);
    prog.push(Inst::Jmp(0));

    if !compile(&ast, &mut prog) {
        return false;
    }
    if prog.len() >= MAX_STATES {
        return false;
    }
    prog.push(Inst::Match);
    run_nfa(&prog, text)
}

enum AtomParse {
    Node(Ast),
    Skip,
    Error,
}

enum PosixClassParse {
    NotPosix,
    Valid(&'static [(char, char)]),
    Invalid,
}

struct Parser<'a> {
    chars: &'a [char],
    pos: usize,
    nodes: usize,
}

impl Parser<'_> {
    fn bump_nodes(&mut self, delta: usize) -> Option<()> {
        let next = self.nodes.checked_add(delta)?;
        if next > MAX_AST_NODES {
            return None;
        }
        self.nodes = next;
        Some(())
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn parse_alt(&mut self, depth: usize) -> Option<Ast> {
        if depth > MAX_DEPTH {
            return None;
        }
        let mut branches = vec![self.parse_seq(depth)?];
        while self.peek() == Some('|') {
            self.next();
            branches.push(self.parse_seq(depth)?);
        }
        Some(if branches.len() == 1 {
            branches.pop().unwrap_or(Ast::Empty)
        } else {
            self.bump_nodes(1)?;
            Ast::Alt(branches)
        })
    }

    fn parse_seq(&mut self, depth: usize) -> Option<Ast> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if (c == ')' && depth > 0) || c == '|' {
                break;
            }
            let mut atom = match self.parse_atom(depth) {
                AtomParse::Node(a) => a,
                AtomParse::Skip => continue,
                AtomParse::Error => return None,
            };
            if let Some(q) = self.peek() {
                match q {
                    '*' => {
                        self.next();
                        self.bump_nodes(1)?;
                        atom = Ast::Star(Box::new(atom));
                    }
                    '+' => {
                        self.next();
                        self.bump_nodes(1)?;
                        atom = Ast::Plus(Box::new(atom));
                    }
                    '?' => {
                        self.next();
                        self.bump_nodes(1)?;
                        atom = Ast::Quest(Box::new(atom));
                    }
                    '{' => {
                        if matches!(atom, Ast::Start | Ast::End) {
                            return None;
                        }
                        let (min, max) = self.parse_bound()?;
                        atom = self.apply_bound(atom, min, max)?;
                    }
                    _ => {}
                }
                // Reject consecutive/stacked quantifiers (`a**`, `a+*`, `a{2}*`, etc.)
                // per POSIX ERE, preventing unbounded Box<Ast> chaining.
                if matches!(self.peek(), Some('*' | '+' | '?' | '{')) {
                    return None;
                }
            }
            items.push(atom);
        }
        Some(match items.len() {
            0 => Ast::Empty,
            1 => items.pop().unwrap_or(Ast::Empty),
            _ => {
                self.bump_nodes(1)?;
                Ast::Seq(items)
            }
        })
    }

    fn parse_uint(&mut self) -> Option<usize> {
        let mut val = 0usize;
        let mut saw_digit = false;
        while let Some(c) = self.peek() {
            if let Some(d) = c.to_digit(10) {
                self.next();
                saw_digit = true;
                val = val.checked_mul(10)?.checked_add(d as usize)?;
                if val > MAX_STATES {
                    return None;
                }
            } else {
                break;
            }
        }
        saw_digit.then_some(val)
    }

    fn parse_bound(&mut self) -> Option<(usize, Option<usize>)> {
        if self.next() != Some('{') {
            return None;
        }
        let min = self.parse_uint()?;
        match self.next()? {
            '}' => Some((min, Some(min))),
            ',' => {
                if self.peek() == Some('}') {
                    self.next();
                    Some((min, None))
                } else {
                    let max = self.parse_uint()?;
                    if self.next() != Some('}') || max < min {
                        return None;
                    }
                    Some((min, Some(max)))
                }
            }
            _ => None,
        }
    }

    fn apply_bound(&mut self, atom: Ast, min: usize, max: Option<usize>) -> Option<Ast> {
        let atom_nodes = count_ast_nodes(&atom);
        match (min, max) {
            (0, Some(0)) => Some(Ast::Empty),
            (0, Some(1)) => {
                self.bump_nodes(1)?;
                Some(Ast::Quest(Box::new(atom)))
            }
            (1, Some(1)) => Some(atom),
            (0, None) => {
                self.bump_nodes(1)?;
                Some(Ast::Star(Box::new(atom)))
            }
            (1, None) => {
                self.bump_nodes(1)?;
                Some(Ast::Plus(Box::new(atom)))
            }
            (m, None) => {
                let extra_copies = m.saturating_sub(1);
                self.bump_nodes(extra_copies.checked_mul(atom_nodes)?.checked_add(2)?)?;
                let mut seq = Vec::with_capacity(m);
                for _ in 0..extra_copies {
                    seq.push(atom.clone());
                }
                seq.push(Ast::Plus(Box::new(atom)));
                Some(Ast::Seq(seq))
            }
            (m, Some(n)) => {
                let opt = n - m;
                let extra_copies = n.saturating_sub(1);
                let overhead = opt.checked_add(1)?;
                self.bump_nodes(
                    extra_copies
                        .checked_mul(atom_nodes)?
                        .checked_add(overhead)?,
                )?;
                let mut seq = Vec::with_capacity(n);
                for _ in 0..m {
                    seq.push(atom.clone());
                }
                for _ in 0..opt {
                    seq.push(Ast::Quest(Box::new(atom.clone())));
                }
                Some(Ast::Seq(seq))
            }
        }
    }

    fn parse_atom(&mut self, depth: usize) -> AtomParse {
        let Some(c) = self.next() else {
            return AtomParse::Error;
        };
        if self.bump_nodes(1).is_none() {
            return AtomParse::Error;
        }
        match c {
            '^' => AtomParse::Node(Ast::Start),
            '$' => AtomParse::Node(Ast::End),
            '.' => AtomParse::Node(Ast::Any),
            '(' => {
                let Some(inner) = self.parse_alt(depth + 1) else {
                    return AtomParse::Error;
                };
                if self.peek() != Some(')') {
                    return AtomParse::Error;
                }
                self.next();
                AtomParse::Node(inner)
            }
            '[' => match self.parse_class() {
                Some(cls) => AtomParse::Node(cls),
                None => AtomParse::Error,
            },
            '\\' => match self.next() {
                Some(esc) => AtomParse::Node(Ast::Char(unescape_char(esc))),
                None => AtomParse::Error,
            },
            '{' => AtomParse::Error,
            '*' | '+' | '?' => AtomParse::Skip,
            lit => AtomParse::Node(Ast::Char(lit)),
        }
    }

    fn try_parse_posix_class(&mut self) -> PosixClassParse {
        // Called right after consuming '[' when `self.peek() == Some(':')`.
        // Look ahead for `:<name>:]` where `<name>` is ASCII alphabetic.
        let mut scan = self.pos + 1;
        while let Some(&ch) = self.chars.get(scan) {
            if ch.is_ascii_alphabetic() {
                scan += 1;
            } else {
                break;
            }
        }
        if scan > self.pos + 1
            && self.chars.get(scan) == Some(&':')
            && self.chars.get(scan + 1) == Some(&']')
        {
            let name: String = self.chars[self.pos + 1..scan].iter().collect();
            self.pos = scan + 2;
            match posix_class_ranges(&name) {
                Some(ranges) => PosixClassParse::Valid(ranges),
                None => PosixClassParse::Invalid,
            }
        } else {
            PosixClassParse::NotPosix
        }
    }

    fn parse_class(&mut self) -> Option<Ast> {
        let neg = if self.peek() == Some('^') {
            self.next();
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut first = true;
        let mut closed = false;
        while let Some(c) = self.next() {
            if c == ']' && !first {
                closed = true;
                break;
            }
            first = false;
            if c == '[' && self.peek() == Some(':') {
                match self.try_parse_posix_class() {
                    PosixClassParse::Valid(posix) => {
                        ranges.extend_from_slice(posix);
                        continue;
                    }
                    PosixClassParse::Invalid => return None,
                    PosixClassParse::NotPosix => {}
                }
            }
            let start = if c == '\\' {
                unescape_char(self.next()?)
            } else {
                c
            };
            if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|&n| n != ']') {
                self.next(); // consume '-'
                let raw_end = self.next()?;
                let end = if raw_end == '\\' {
                    unescape_char(self.next()?)
                } else {
                    raw_end
                };
                if start <= end {
                    ranges.push((start, end));
                } else {
                    ranges.push((end, start));
                }
                continue;
            }
            ranges.push((start, start));
        }
        closed.then_some(Ast::Class { ranges, neg })
    }
}

fn posix_class_ranges(name: &str) -> Option<&'static [(char, char)]> {
    match name {
        "alnum" => Some(&[('0', '9'), ('A', 'Z'), ('a', 'z')]),
        "alpha" => Some(&[('A', 'Z'), ('a', 'z')]),
        "ascii" => Some(&[('\x00', '\x7f')]),
        "blank" => Some(&[(' ', ' '), ('\t', '\t')]),
        "cntrl" => Some(&[('\x00', '\x1f'), ('\x7f', '\x7f')]),
        "digit" => Some(&[('0', '9')]),
        "graph" => Some(&[('!', '~')]),
        "lower" => Some(&[('a', 'z')]),
        "print" => Some(&[(' ', '~')]),
        "punct" => Some(&[('!', '/'), (':', '@'), ('[', '`'), ('{', '~')]),
        "space" => Some(&[('\t', '\r'), (' ', ' ')]),
        "upper" => Some(&[('A', 'Z')]),
        "xdigit" => Some(&[('0', '9'), ('A', 'F'), ('a', 'f')]),
        _ => None,
    }
}

fn unescape_char(c: char) -> char {
    match c {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        other => other,
    }
}

fn compile(ast: &Ast, prog: &mut Vec<Inst>) -> bool {
    if prog.len() >= MAX_STATES {
        return false;
    }
    match ast {
        Ast::Empty => true,
        Ast::Char(c) => {
            prog.push(Inst::Char(*c));
            true
        }
        Ast::Any => {
            prog.push(Inst::Any);
            true
        }
        Ast::Class { ranges, neg } => {
            prog.push(Inst::Class {
                ranges: ranges.clone(),
                neg: *neg,
            });
            true
        }
        Ast::Start => {
            prog.push(Inst::Start);
            true
        }
        Ast::End => {
            prog.push(Inst::End);
            true
        }
        Ast::Seq(items) => items.iter().all(|it| compile(it, prog)),
        Ast::Alt(branches) => {
            let mut jmp_ends = Vec::with_capacity(branches.len());
            for (i, b) in branches.iter().enumerate() {
                if i + 1 < branches.len() {
                    let split_idx = prog.len();
                    prog.push(Inst::Split(split_idx + 1, 0));
                    if !compile(b, prog) {
                        return false;
                    }
                    let jmp_idx = prog.len();
                    prog.push(Inst::Jmp(0));
                    jmp_ends.push(jmp_idx);
                    let next_branch = prog.len();
                    prog[split_idx] = Inst::Split(split_idx + 1, next_branch);
                } else if !compile(b, prog) {
                    return false;
                }
            }
            let end = prog.len();
            for j in jmp_ends {
                prog[j] = Inst::Jmp(end);
            }
            true
        }
        Ast::Star(inner) => {
            let split_idx = prog.len();
            prog.push(Inst::Split(split_idx + 1, 0));
            if !compile(inner, prog) {
                return false;
            }
            prog.push(Inst::Jmp(split_idx));
            let after = prog.len();
            prog[split_idx] = Inst::Split(split_idx + 1, after);
            true
        }
        Ast::Plus(inner) => {
            let start = prog.len();
            if !compile(inner, prog) {
                return false;
            }
            let split_idx = prog.len();
            prog.push(Inst::Split(start, split_idx + 1));
            true
        }
        Ast::Quest(inner) => {
            let split_idx = prog.len();
            prog.push(Inst::Split(split_idx + 1, 0));
            if !compile(inner, prog) {
                return false;
            }
            let after = prog.len();
            prog[split_idx] = Inst::Split(split_idx + 1, after);
            true
        }
    }
}

fn add_state(
    prog: &[Inst],
    states: &mut Vec<usize>,
    visited: &mut [u32],
    gen_id: u32,
    pc: usize,
    pos: usize,
    len: usize,
) {
    let mut stack = vec![pc];
    while let Some(cur) = stack.pop() {
        if cur >= prog.len() || visited[cur] == gen_id {
            continue;
        }
        visited[cur] = gen_id;
        match prog[cur] {
            Inst::Jmp(target) => stack.push(target),
            Inst::Split(a, b) => {
                stack.push(b);
                stack.push(a);
            }
            Inst::Start => {
                if pos == 0 {
                    stack.push(cur + 1);
                }
            }
            Inst::End => {
                if pos == len {
                    stack.push(cur + 1);
                }
            }
            _ => states.push(cur),
        }
    }
}

fn run_nfa(prog: &[Inst], text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();
    let mut visited = vec![0u32; prog.len()];
    let mut gen_id = 1u32;
    let mut cur = Vec::new();
    let mut next = Vec::new();

    add_state(prog, &mut cur, &mut visited, gen_id, 0, 0, len);

    for (pos, &ch) in chars.iter().enumerate() {
        if cur.iter().any(|&pc| matches!(prog[pc], Inst::Match)) {
            return true;
        }
        gen_id = gen_id.wrapping_add(1).max(1);
        next.clear();
        for &pc in &cur {
            let matched = match &prog[pc] {
                Inst::Char(c) => *c == ch,
                Inst::Any => true,
                Inst::Class { ranges, neg } => {
                    let hit = ranges.iter().any(|&(lo, hi)| ch >= lo && ch <= hi);
                    if *neg {
                        !hit
                    } else {
                        hit
                    }
                }
                _ => false,
            };
            if matched {
                add_state(prog, &mut next, &mut visited, gen_id, pc + 1, pos + 1, len);
            }
        }
        std::mem::swap(&mut cur, &mut next);
        if cur.is_empty() {
            return false;
        }
    }

    cur.iter().any(|&pc| matches!(prog[pc], Inst::Match))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iterative_drop_handles_deep_ast_chain() {
        let mut node = Ast::Char('a');
        for _ in 0..100_000 {
            node = Ast::Star(Box::new(node));
        }
        drop(node);
    }

    #[test]
    fn rejects_chained_quantifiers_and_unclosed_delimiters() {
        let chain = format!("a{}", "*".repeat(60_000));
        assert!(!regex_match(&chain, "aaaa"));
        assert!(!regex_match("a**", "aa"));
        assert!(!regex_match("a++", "aa"));
        assert!(!regex_match("a??", "a"));
        assert!(!regex_match("a+*", "a"));
        assert!(!regex_match("a{2}*", "aa"));
        assert!(!regex_match("a*{2}", "aa"));
        assert!(!regex_match("a{1}{2}", "aa"));
        assert!(!regex_match("^(abc", "abc"));
        assert!(!regex_match("^[abc", "a"));
        assert!(!regex_match("^abc\\", "abc\\"));
        assert!(!regex_match("^{2}", "{2}"));
    }

    #[test]
    fn posix_classes_and_bounded_intervals() {
        assert!(regex_match("^[[:space:]]*%PDF", " \t\n%PDF-1.7"));
        assert!(regex_match("^[[:space:]]*%PDF", "%PDF-1.7"));
        assert!(!regex_match("^[[:space:]]*%PDF", ":]%PDF"));
        assert!(!regex_match("^[[:space:]]*%PDF", "s]%PDF"));

        assert!(regex_match("^[[:digit:]]+$", "0123456789"));
        assert!(!regex_match("^[[:digit:]]+$", "12a"));
        assert!(regex_match("^[^[:digit:]]+$", "abc"));
        assert!(!regex_match("^[^[:digit:]]+$", "a1c"));
        assert!(regex_match("^[[:xdigit:]]+$", "deadBEEF09"));
        assert!(regex_match("^[[:alpha:]]+$", "AbCd"));
        assert!(regex_match("^[[:alnum:]_]+$", "foo_42"));
        assert!(regex_match("^[[:upper:]][[:lower:]]+$", "Hello"));
        assert!(regex_match("^[[:blank:]]+$", " \t"));
        assert!(!regex_match("^[[:blank:]]+$", "\n"));
        assert!(regex_match("^[[:punct:]]+$", "!@#$%"));
        assert!(regex_match("^[[:print:]]+$", "hello 123!"));
        // Unknown POSIX class fails closed.
        assert!(!regex_match("^[[:bogus:]]$", "a"));

        // Bounded intervals {m}, {m,}, {m,n}.
        assert!(regex_match("^[0-9]{4}$", "2026"));
        assert!(!regex_match("^[0-9]{4}$", "1{4}"));
        assert!(!regex_match("^[0-9]{4}$", "202"));
        assert!(!regex_match("^[0-9]{4}$", "20260"));
        assert!(regex_match("^a{2,4}$", "aa"));
        assert!(regex_match("^a{2,4}$", "aaa"));
        assert!(regex_match("^a{2,4}$", "aaaa"));
        assert!(!regex_match("^a{2,4}$", "a"));
        assert!(!regex_match("^a{2,4}$", "aaaaa"));
        assert!(regex_match("^a{2,}$", "aa"));
        assert!(regex_match("^a{2,}$", "aaaaaa"));
        assert!(!regex_match("^a{2,}$", "a"));
        assert!(regex_match("^a{0}b$", "b"));
        assert!(!regex_match("^a{0}b$", "ab"));
        assert!(regex_match("^a{0,2}b$", "b"));
        assert!(regex_match("^a{0,2}b$", "aab"));
        assert!(!regex_match("^a{0,2}b$", "aaab"));

        // Inverted, malformed, or explosive intervals fail closed cleanly.
        assert!(!regex_match("^a{4,2}$", "aaa"));
        assert!(!regex_match("^a{bad}$", "a{bad}"));
        assert!(!regex_match("^a{100000}$", "a"));
        assert!(!regex_match("^((((a{10}){10}){10}){10})$", "aaaa"));
        // Escaped braces match literally.
        assert!(regex_match("^a\\{4\\}$", "a{4}"));
    }

    #[test]
    fn coverage_bounds_posix_skip_and_state_limits() {
        // apply_bound special arms: {0,1}, {1,1}, {0,}, {1,}, and count_ast_nodes on Star/Plus/Quest.
        assert!(regex_match("^a{0,1}$", ""));
        assert!(regex_match("^a{0,1}$", "a"));
        assert!(!regex_match("^a{0,1}$", "aa"));
        assert!(regex_match("^a{1,1}$", "a"));
        assert!(!regex_match("^a{1,1}$", ""));
        assert!(regex_match("^a{0,}$", ""));
        assert!(regex_match("^a{0,}$", "aaa"));
        assert!(regex_match("^a{1,}$", "a"));
        assert!(!regex_match("^a{1,}$", ""));
        assert!(regex_match("^(a*){2}$", "aaa"));
        assert!(regex_match("^(a+){2}$", "aa"));
        assert!(regex_match("^(a?){2}$", "a"));

        // Malformed bound delimiter and bare leading quantifiers / braces.
        assert!(!regex_match("a{2x}", "aa"));
        assert!(!regex_match("{2}", "{2}"));
        assert!(regex_match("*ok", "ok"));
        assert!(regex_match("+ok", "ok"));
        assert!(regex_match("?ok", "ok"));

        // Non-POSIX bracket sequences starting with `[:` fall back cleanly to literal class chars.
        assert!(regex_match("^[[:123]]$", "1]"));
        assert!(regex_match("^[[:foo]$", "f"));
        assert!(regex_match("^[[:ascii:][:cntrl:][:graph:]]+$", "A\x01!"));

        // Exceed MAX_AST_NODES in parse_atom (> 4096).
        let huge_nodes = "a".repeat(MAX_AST_NODES + 5);
        assert!(!regex_match(&huge_nodes, "a"));

        // Exact MAX_STATES boundary after compile (3 prefix insts + 2045 chars == 2048).
        let exact_limit = "a".repeat(MAX_STATES - 3);
        assert!(!regex_match(&exact_limit, &exact_limit));

        // Compile state-limit failures inside Alt final branch, Star, Plus, and Quest.
        let over = "a".repeat(MAX_STATES);
        assert!(!regex_match(&format!("x|{over}"), "x"));
        assert!(!regex_match(&format!("({over})*"), "a"));
        assert!(!regex_match(&format!("({over})+"), "a"));
        assert!(!regex_match(&format!("({over})?"), "a"));

        // Direct run_nfa early exit when active state set becomes empty.
        let anchored = vec![Inst::Char('a'), Inst::Match];
        assert!(!run_nfa(&anchored, "bb"));
    }
}
