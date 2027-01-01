//! Small helpers over tree-sitter.

use tree_sitter::{Language, Node, Parser, Tree};

pub fn parse(language: Language, text: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser.set_language(&language).ok()?;
    parser.parse(text, None)
}

pub fn text<'a>(node: Node, source: &'a str) -> &'a str {
    &source[node.byte_range()]
}

pub fn line(node: Node) -> usize {
    node.start_position().row + 1
}

pub fn named_children(node: Node) -> Vec<Node> {
    (0..node.named_child_count()).filter_map(|i| node.named_child(i as u32)).collect()
}

/// Visit every node in source order. A loop, so deeply nested code cannot overflow the stack.
pub fn walk<'t>(root: Node<'t>, mut visit: impl FnMut(Node<'t>)) {
    let mut cursor = root.walk();
    loop {
        visit(cursor.node());
        if cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return;
            }
        }
    }
}

/// Code on one line, for messages.
pub fn compact(code: &str) -> String {
    code.split_whitespace().collect::<Vec<_>>().join(" ")
}
