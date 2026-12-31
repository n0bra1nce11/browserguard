//! Estimates how deeply a recursive parser would descend, without recursion itself.
//!
//! Brackets are the obvious case, but `a=>a=>a`, `if(a)if(a)`, `!!!!x` and `a?b:a?b:c`
//! recurse too. The scanner keeps one counter for each open bracket and adds one for each
//! token that can hold another construct inside it.

#[derive(Clone, Copy, PartialEq, Eq)]
enum Previous {
    /// The next token starts an operand or statement.
    Open,
    /// An operand has just ended.
    Operand,
    /// `;` or a statement separator.
    Boundary,
    /// A block has just ended. A `/` here starts a regular expression.
    Block,
}

struct Level {
    chain: usize,
    /// `}` returns to a template literal.
    template: bool,
    /// `if (…)`, `for (…)`: the closing bracket does not end an operand.
    control: bool,
    /// The brackets hold statements.
    block: bool,
    /// A function or class statement has started and its body follows.
    declaration: bool,
}

const NESTING_WORDS: [&str; 14] =
    ["if", "for", "while", "do", "with", "else", "new", "typeof", "void", "delete", "await", "yield", "extends", "function"];
const CONTROL_WORDS: [&str; 5] = ["if", "for", "while", "with", "catch"];
const CAST_WEIGHT: usize = 24;
const OPERATOR_WORDS: [&str; 10] = ["in", "of", "instanceof", "return", "throw", "class", "const", "let", "var", "export"];

const fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b == b'#' || b >= 0x80
}

/// Returns true when the estimate stays within `limit`.
#[must_use]
pub fn within(source: &str, limit: usize) -> bool {
    Scanner {
        b: source.as_bytes(),
        at: 0,
        levels: vec![Level { chain: 0, template: false, control: false, block: true, declaration: false }],
        total: 0,
        previous: Previous::Boundary,
        control_next: false,
        block_next: false,
    }
    .run(limit)
}

struct Scanner<'a> {
    b: &'a [u8],
    at: usize,
    levels: Vec<Level>,
    total: usize,
    previous: Previous,
    control_next: bool,
    block_next: bool,
}

impl Scanner<'_> {
    fn peek(&self, offset: usize) -> u8 {
        self.b.get(self.at + offset).copied().unwrap_or(0)
    }
    fn reset(&mut self) {
        if let Some(level) = self.levels.last_mut() {
            self.total -= level.chain;
            level.chain = 0;
        }
    }
    fn nest(&mut self) {
        if let Some(level) = self.levels.last_mut() {
            level.chain += 1;
            self.total += 1;
        }
    }
    /// Called where an operand or statement begins.
    fn begin(&mut self) {
        if self.previous != Previous::Open {
            self.reset();
        }
    }
    fn open(&mut self, template: bool, brace: bool) {
        let declared = brace && self.levels.last_mut().is_some_and(|l| std::mem::take(&mut l.declaration));
        let block = std::mem::take(&mut self.block_next) || declared || matches!(self.previous, Previous::Boundary | Previous::Block);
        let block = brace && block;
        self.levels.push(Level { chain: 0, template, control: std::mem::take(&mut self.control_next), block, declaration: false });
        self.total += 1;
        self.previous = if block { Previous::Boundary } else { Previous::Open };
    }
    fn close(&mut self) -> bool {
        if self.levels.len() < 2 {
            self.previous = Previous::Operand;
            return false;
        }
        let Some(level) = self.levels.pop() else { return false };
        self.total -= level.chain + 1;
        self.block_next = level.control;
        self.previous = if level.control {
            Previous::Open
        } else if level.block {
            Previous::Block
        } else {
            Previous::Operand
        };
        level.template
    }

    fn run(mut self, limit: usize) -> bool {
        while self.at < self.b.len() {
            if self.total > limit {
                return false;
            }
            let c = self.peek(0);
            if !matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b'{' | b'/') {
                self.block_next = false;
            }
            match c {
                b' ' | b'\t' | b'\r' | b'\n' => self.at += 1,
                b'/' if self.peek(1) == b'/' => self.line_comment(),
                b'/' if self.peek(1) == b'*' => {
                    self.at += 2;
                    self.skip_until(b"*/");
                }
                b'/' if self.previous != Previous::Operand => {
                    self.begin();
                    self.regex();
                    self.previous = Previous::Operand;
                }
                b'"' | b'\'' => {
                    self.begin();
                    self.string(c);
                    self.previous = Previous::Operand;
                }
                b'`' => {
                    self.at += 1;
                    self.template();
                }
                b'(' | b'[' | b'{' => {
                    self.at += 1;
                    if self.previous == Previous::Boundary {
                        self.reset();
                    }
                    self.open(false, c == b'{');
                }
                b')' | b']' | b'}' => {
                    self.at += 1;
                    if self.close() && c == b'}' {
                        self.template();
                    }
                }
                b';' => {
                    self.at += 1;
                    self.previous = Previous::Boundary;
                }
                b',' => {
                    self.at += 1;
                    self.reset();
                    self.previous = Previous::Open;
                }
                // Not allowed here. The parser skips it, and a `/` after it divides.
                b'\\' | 0..=8 | 14..=31 | 127 => {
                    self.at += 1;
                    self.previous = Previous::Operand;
                }
                c if is_word(c) => self.word(),
                _ => self.operator(c),
            }
        }
        self.total <= limit
    }

    fn word(&mut self) {
        let start = self.at;
        while self.at < self.b.len() && is_word(self.peek(0)) {
            self.at += 1;
        }
        let word = self.b.get(start..self.at).and_then(|w| std::str::from_utf8(w).ok()).unwrap_or("");
        let after_dot = start.checked_sub(1).and_then(|i| self.b.get(i)) == Some(&b'.');
        if after_dot {
            self.previous = Previous::Operand;
            return;
        }
        if matches!(word, "case" | "default") {
            self.reset();
            self.previous = Previous::Open;
            return;
        }
        let statement = matches!(self.previous, Previous::Boundary | Previous::Block);
        if statement
            && matches!(word, "function" | "class")
            && let Some(level) = self.levels.last_mut()
        {
            level.declaration = true;
        }
        if matches!(word, "as" | "satisfies") && self.previous == Previous::Operand {
            self.cast();
            return;
        }
        // `else` and `extends` continue the construct before them.
        if !matches!(word, "else" | "extends" | "in" | "of" | "instanceof") {
            self.begin();
        }
        if NESTING_WORDS.contains(&word) {
            self.nest();
            self.previous = Previous::Open;
            self.control_next = CONTROL_WORDS.contains(&word);
        } else if OPERATOR_WORDS.contains(&word) {
            self.previous = Previous::Open;
        } else {
            self.previous = Previous::Operand;
        }
        self.block_next = matches!(word, "else" | "do" | "try" | "finally");
    }

    /// `x as [` is not JavaScript, but the parser reads the type and tries each level twice.
    /// The high count allows only a few of them inside each other.
    fn cast(&mut self) {
        self.reset();
        for _ in 0..CAST_WEIGHT {
            self.nest();
        }
        let next = self.b.get(self.at..).unwrap_or_default().iter().position(|c| !c.is_ascii_whitespace()).map_or(self.at, |i| self.at + i);
        let divides = self.b.get(next) == Some(&b'/') && !matches!(self.b.get(next + 1), Some(b'/' | b'*'));
        self.previous = if divides { Previous::Operand } else { Previous::Open };
        self.block_next = false;
    }

    fn operator(&mut self, c: u8) {
        let (next, after) = (self.peek(1), self.peek(2));
        let operand_before = self.previous == Previous::Operand;
        if !operand_before {
            self.begin();
        }
        let (length, nests) = match (c, next) {
            (b'.', b'.') if after == b'.' => (3, true),
            (b'?', b'.') => (2, false),
            (b'?', b'?') => (2, false),
            (b'?' | b':', _) => (1, true),
            (b'=', b'>') => (2, true),
            (b'=', b'=') => (if after == b'=' { 3 } else { 2 }, false),
            (b'!', b'=') if operand_before => (if after == b'=' { 3 } else { 2 }, false),
            (b'=', _) => (1, true),
            (b'*', b'*') => (2, true),
            (b'+', b'+') | (b'-', b'-') => {
                self.at += 2;
                // Postfix keeps the operand state.
                if !operand_before {
                    self.nest();
                    self.previous = Previous::Open;
                }
                return;
            }
            (b'+' | b'-' | b'!' | b'~' | b'@', _) if !operand_before => (1, true),
            _ => (1, false),
        };
        self.at += length;
        if nests {
            self.nest();
        }
        if c != b'.' || length == 3 {
            self.previous = Previous::Open;
        }
    }

    /// Four characters end a line in JavaScript.
    fn line_comment(&mut self) {
        while self.at < self.b.len() {
            let ends =
                matches!(self.peek(0), b'\n' | b'\r') || matches!((self.peek(0), self.peek(1), self.peek(2)), (0xe2, 0x80, 0xa8 | 0xa9));
            self.at += 1;
            if ends {
                self.at += if self.peek(0) & 0xc0 == 0x80 { 2 } else { 0 };
                return;
            }
        }
    }
    fn skip_until(&mut self, end: &[u8]) {
        while self.at < self.b.len() {
            if self.b.get(self.at..self.at + end.len()) == Some(end) {
                self.at += end.len();
                return;
            }
            self.at += 1;
        }
    }
    fn string(&mut self, quote: u8) {
        self.at += 1;
        while self.at < self.b.len() {
            match self.peek(0) {
                b'\\' if self.peek(1) == b'\r' && self.peek(2) == b'\n' => self.at += 3,
                b'\\' => self.at += 2,
                b'\n' | b'\r' => return,
                c => {
                    self.at += 1;
                    if c == quote {
                        return;
                    }
                }
            }
        }
    }
    fn regex(&mut self) {
        self.at += 1;
        let mut class = false;
        while self.at < self.b.len() {
            match self.peek(0) {
                b'\\' => self.at += 2,
                b'\n' | b'\r' => return,
                c => {
                    self.at += 1;
                    match c {
                        b'[' => class = true,
                        b']' => class = false,
                        b'/' if !class => return,
                        _ => {}
                    }
                }
            }
        }
    }
    fn template(&mut self) {
        while self.at < self.b.len() {
            match (self.peek(0), self.peek(1)) {
                (b'\\', _) => self.at += 2,
                (b'`', _) => {
                    self.at += 1;
                    self.previous = Previous::Operand;
                    return;
                }
                (b'$', b'{') => {
                    self.at += 2;
                    self.open(true, false);
                    return;
                }
                _ => self.at += 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::within;

    #[test]
    fn ordinary_code_without_semicolons_is_accepted() {
        let line =
            "a = b ? c : d\nif (x) y = !z\nelse z = -1\nfoo(() => { return `a${b}c` })\nconst r = /[(]{3}/g\nlabel: for (;;) break label\n";
        assert!(within(&line.repeat(2000), 32));
    }
    #[test]
    fn flat_lists_are_accepted() {
        assert!(within(&"case 1:".repeat(3000), 32));
        assert!(within(&"a:1,b:!0,".repeat(3000), 32));
        assert!(within(&"x=1;".repeat(3000), 32));
        assert!(within(&"if(a){b()}".repeat(3000), 32));
    }
    #[test]
    fn statement_chains_are_counted_through_blocks_and_separators() {
        assert!(!within(&"if(a){}else ".repeat(3000), 32));
        assert!(!within(&"if(a);else ".repeat(3000), 32));
    }
    #[test]
    fn the_nesting_guard_sees_deep_code_behind_unusual_line_ends() {
        let deep = "(".repeat(3000);
        for start in ["//\r", "//\u{2028}", "//\u{2029}", "{}/\"/;", "function f(){}/\"/;", "if(a){}/\"/;", "`${{}}`;{}/`/;", "'\\\r\n';"] {
            assert!(!super::within(&format!("{start}{deep}"), 256), "{start:?}");
        }
        assert!(super::within("a={}/2;b=(c)/3/d;'x\\\r\ny';{}/\"/.test(z)", 256));
    }
}
