//! Check explicit crate paths between top-level modules on every platform (ADR 0034).
//! The compiler checks visibility. This test also rejects private dependency cycles.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use syn::visit::{self, Visit};
use syn::{Expr, Item, ItemMod, Lit, Meta, Token, UseTree, punctuated::Punctuated};

type Graph = BTreeMap<String, BTreeSet<String>>;

fn test_only(module: &ItemMod) -> bool {
    module.attrs.iter().any(|a| {
        a.path().is_ident("cfg")
            && a.parse_args::<syn::Ident>()
                .is_ok_and(|name| name == "test")
    })
}

// Include both the default file and platform-specific path alternatives.
fn files(dir: &Path, module: &ItemMod) -> Vec<PathBuf> {
    let name = module.ident.to_string();
    let mut found = vec![
        dir.join(format!("{name}.rs")),
        dir.join(&name).join("mod.rs"),
    ];
    for attr in &module.attrs {
        let mut paths = vec![&attr.meta];
        let nested;
        if attr.path().is_ident("cfg_attr") {
            nested = attr
                .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                .expect("cfg_attr");
            paths.extend(nested.iter().skip(1));
        }
        for meta in paths {
            if let Meta::NameValue(pair) = meta
                && pair.path.is_ident("path")
                && let Expr::Lit(value) = &pair.value
                && let Lit::Str(file) = &value.lit
            {
                found.push(dir.join(file.value()));
            }
        }
    }
    found.retain(|f| f.is_file());
    assert!(
        !found.is_empty(),
        "missing module {name} in {}",
        dir.display()
    );
    found
}

fn parse(path: &Path) -> syn::File {
    let text = fs::read_to_string(path).expect("Rust source");
    syn::parse_file(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

struct Imports<'a> {
    dir: PathBuf,
    depth: usize,
    targets: &'a mut BTreeSet<String>,
}

impl Imports<'_> {
    // The remaining levels to the crate root. Once there, the first name is the target.
    fn add_use(&mut self, tree: &UseTree, levels: usize) {
        let ident = match tree {
            UseTree::Group(g) => {
                for item in &g.items {
                    self.add_use(item, levels);
                }
                return;
            }
            UseTree::Path(p) if levels > 0 && p.ident == "crate" => {
                return self.add_use(&p.tree, 0);
            }
            UseTree::Path(p) if levels > 0 && p.ident == "super" => {
                return self.add_use(&p.tree, levels - 1);
            }
            UseTree::Path(p) => &p.ident,
            UseTree::Name(n) => &n.ident,
            UseTree::Rename(r) => &r.ident,
            UseTree::Glob(_) => return,
        };
        if levels == 0 {
            self.targets.insert(ident.to_string());
        }
    }
}

impl<'ast> Visit<'ast> for Imports<'_> {
    fn visit_use_tree(&mut self, tree: &'ast UseTree) {
        self.add_use(tree, self.depth);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let mut segments = path.segments.iter().map(|s| &s.ident);
        let level = match segments.next() {
            Some(id) if id == "crate" => Some(0),
            Some(id) if id == "super" => self.depth.checked_sub(1),
            _ => None,
        };
        if let Some(n) = level
            && segments.by_ref().take(n).all(|id| id == "super")
            && let Some(target) = segments.next()
        {
            self.targets.insert(target.to_string());
        }
        visit::visit_path(self, path);
    }

    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        if test_only(module) {
            return;
        }
        let mut child = Imports {
            dir: self.dir.join(module.ident.to_string()),
            depth: self.depth + 1,
            targets: self.targets,
        };
        if module.content.is_some() {
            visit::visit_item_mod(&mut child, module);
        } else {
            for file in files(&self.dir, module) {
                child.visit_file(&parse(&file));
            }
        }
    }
}

fn visit_module(graph: &mut Graph, stack: &mut Vec<String>, name: String, root: &Path) {
    if let Some(i) = stack.iter().position(|n| n == &name) {
        panic!("{}: {} -> {name}", root.display(), stack[i..].join(" -> "));
    }
    if let Some(deps) = graph.remove(&name) {
        stack.push(name);
        for dep in deps {
            visit_module(graph, stack, dep, root);
        }
        stack.pop();
    }
}

// The data plane contract points inward. Only the adapters may depend on concrete backends.
fn check_mesh_boundary(graph: &Graph) {
    for model in [
        "access",
        "config",
        "coord",
        "dataplane",
        "engine",
        "forward",
        "members",
        "path",
        "probe",
        "prober",
        "punch",
        "routes",
    ] {
        for backend in ["linux", "macos", "runtime", "sys", "userspace"] {
            assert!(
                !graph[model].contains(backend),
                "nett-mesh: {model} -> {backend}"
            );
        }
    }
}

#[test]
fn top_level_modules_are_acyclic() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace crates");
    for entry in fs::read_dir(crates).expect("packages") {
        let src = entry.expect("package").path().join("src");
        for root in [src.join("main.rs"), src.join("lib.rs")] {
            if !root.is_file() {
                continue;
            }
            let mut graph = Graph::new();
            for item in parse(&root).items {
                if let Item::Mod(module) = item {
                    let name = module.ident.to_string();
                    let targets = graph.entry(name.clone()).or_default();
                    Imports {
                        dir: src.clone(),
                        depth: 0,
                        targets,
                    }
                    .visit_item_mod(&module);
                    targets.remove(&name);
                }
            }
            if root.ends_with("nett-mesh/src/lib.rs") {
                check_mesh_boundary(&graph);
            }
            while let Some(name) = graph.keys().next().cloned() {
                visit_module(&mut graph, &mut Vec::new(), name, &root);
            }
        }
    }
}

#[test]
fn platform_files_and_local_imports_count_but_test_modules_do_not() {
    let src = tempfile::tempdir().expect("fixture");
    fs::write(
        src.path().join("service.rs"),
        "fn start() { use super::defaults::Port; }",
    )
    .expect("default adapter");
    fs::write(
        src.path().join("alternate.rs"),
        r#"
            mod nested { use super::super::{platform as os, socket::Addr}; }
            fn boot() { crate::config::load(); }
            #[cfg(test)] mod tests { use crate::fixtures; }
        "#,
    )
    .expect("alternate adapter");
    let mut targets = BTreeSet::new();
    Imports {
        dir: src.path().into(),
        depth: 0,
        targets: &mut targets,
    }
    .visit_item_mod(
        &syn::parse_str(r#"#[cfg_attr(target_os = "linux", path = "alternate.rs")] mod service;"#)
            .expect("module declaration"),
    );
    assert_eq!(
        targets,
        ["config", "defaults", "platform", "socket"]
            .map(String::from)
            .into()
    );
}

#[test]
#[should_panic(expected = "model -> driver -> model")]
fn detects_a_cycle_through_a_grouped_import() {
    let mut graph = Graph::new();
    for (name, text) in [
        ("model", "use crate::{driver as service, data::Id};"),
        (
            "driver",
            "mod helper { fn update() { super::super::model::apply(); } }",
        ),
    ] {
        Imports {
            dir: PathBuf::new(),
            depth: 1,
            targets: graph.entry(name.into()).or_default(),
        }
        .visit_file(&syn::parse_file(text).expect("fixture"));
    }
    visit_module(
        &mut graph,
        &mut Vec::new(),
        "model".into(),
        Path::new("fixture"),
    );
}
