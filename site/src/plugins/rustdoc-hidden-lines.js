// rustdoc compiles a line that starts with `# ` in a Rust code block and leaves it out of the rendered block.
// `cargo test --doc -p markdown-doctests` compiles these blocks, so the site hides the same lines.
export const hideRustdocHiddenLines = {
	name: 'hide-rustdoc-hidden-lines',
	code(node, ctx) {
		if (!/^rust(,|$)/.test(node.lang ?? '')) return;
		const shown = node.value.split('\n').filter((line) => !/^\s*#( |$)/.test(line));
		ctx.setProperty(node, 'lang', 'rust');
		ctx.setProperty(node, 'value', shown.join('\n'));
	},
};
