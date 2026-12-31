//! Reguły wyboru paska adresu w drzewie dostępności okna przeglądarki (MSAA, zapas dla UI Automation).
//!
//! Ochrona przed podszyciem: strona może pokazać pole z „adresem”, dlatego pole jest przyjmowane tylko poza
//! treścią strony (bez przodka „dokument”) i wewnątrz paska narzędzi, a wynik tylko wtedy, gdy jest dokładnie
//! jedno takie pole. Droga do pola jest zapamiętywana (pełne szukanie trwa ~1 s), ale przy jej użyciu reguły
//! są sprawdzane ponownie.

use crate::autotype::page_host;
use std::time::{Duration, Instant};

pub const ROLE_DOCUMENT: i32 = 15;
pub const ROLE_TOOLBAR: i32 = 22;
pub const ROLE_TEXT: i32 = 42;
pub const ROLE_COMBOBOX: i32 = 46;
/// Gałęzie, w których paska adresu na pewno nie ma (przyciski, grafiki, karty, treść strony).
const LEAF_ROLES: [i32; 9] = [ROLE_DOCUMENT, 12, 30, 37, 40, 41, 43, 57, 60];
const MAX_NODES: usize = 4000;
const MAX_TIME: Duration = Duration::from_secs(4);
const MAX_DEPTH: usize = 40;

/// Drzewo dostępności (w Windows: IAccessible; w testach: atrapa).
pub trait AccTree {
    type Node;
    fn role(&self, node: &Self::Node) -> Option<i32>;
    fn value(&self, node: &Self::Node) -> Option<String>;
    /// Dzieci jako węzły (`None` dla prostych elementów bez własnego obiektu).
    fn children(&self, node: &Self::Node) -> Vec<Option<Self::Node>>;
}

fn accept<T: AccTree>(tree: &T, node: &T::Node, role: Option<i32>, under_toolbar: bool) -> Option<String> {
    if !under_toolbar || !matches!(role, Some(ROLE_TEXT | ROLE_COMBOBOX)) {
        return None;
    }
    tree.value(node).filter(|v| page_host(v).is_some())
}

/// Szybki odczyt zapamiętaną drogą (po drodze nie wolno wejść w treść strony).
pub fn follow<T: AccTree>(tree: &T, root: T::Node, path: &[usize]) -> Option<String> {
    let mut node = root;
    let mut under_toolbar = false;
    for &index in path {
        let role = tree.role(&node);
        if role == Some(ROLE_DOCUMENT) {
            return None;
        }
        under_toolbar |= role == Some(ROLE_TOOLBAR);
        node = tree.children(&node).into_iter().nth(index).flatten()?;
    }
    accept(tree, &node, tree.role(&node), under_toolbar)
}

struct Walk {
    started: Instant,
    visited: usize,
    found: Vec<(String, Vec<usize>)>,
}

fn walk<T: AccTree>(tree: &T, node: &T::Node, path: &mut Vec<usize>, under_toolbar: bool, w: &mut Walk) -> Result<(), ()> {
    w.visited += 1;
    if w.visited > MAX_NODES || w.started.elapsed() > MAX_TIME || path.len() > MAX_DEPTH {
        return Err(()); // za duże drzewo okna
    }
    let role = tree.role(node);
    if let Some(value) = accept(tree, node, role, under_toolbar) {
        w.found.push((value, path.clone()));
        if w.found.len() > 1 {
            return Ok(());
        }
    }
    if role.is_some_and(|r| LEAF_ROLES.contains(&r)) {
        return Ok(());
    }
    let under_toolbar = under_toolbar || role == Some(ROLE_TOOLBAR);
    for (i, kid) in tree.children(node).iter().enumerate() {
        if let Some(kid) = kid {
            if w.found.len() > 1 {
                break;
            }
            path.push(i);
            let r = walk(tree, kid, path, under_toolbar, w);
            path.pop();
            r?;
        }
    }
    Ok(())
}

/// Pełne przeszukanie okna: (adres, droga) dla dokładnie jednego pola, inaczej `None`.
pub fn search<T: AccTree>(tree: &T, root: &T::Node) -> Option<(String, Vec<usize>)> {
    let mut w = Walk { started: Instant::now(), visited: 0, found: Vec::new() };
    walk(tree, root, &mut Vec::new(), false, &mut w).ok()?;
    (w.found.len() == 1).then(|| w.found.pop().unwrap())
}

/// Najpierw zapamiętana droga, potem pełne szukanie (nowa droga zapisywana w `remembered`).
pub fn address_bar_value<T: AccTree>(tree: &T, root: impl Fn() -> Option<T::Node>, remembered: &mut Option<Vec<usize>>) -> Option<String> {
    if let Some(path) = remembered.as_deref() {
        if let Some(v) = root().and_then(|r| follow(tree, r, path)) {
            return Some(v);
        }
    }
    let (value, path) = search(tree, &root()?)?;
    *remembered = Some(path);
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct N {
        role: i32,
        value: Option<&'static str>,
        kids: Vec<N>,
    }

    fn n(role: i32, value: Option<&'static str>, kids: Vec<N>) -> N {
        N { role, value, kids }
    }

    struct Fake;

    impl AccTree for Fake {
        type Node = N;
        fn role(&self, node: &N) -> Option<i32> {
            Some(node.role)
        }
        fn value(&self, node: &N) -> Option<String> {
            node.value.map(str::to_string)
        }
        fn children(&self, node: &N) -> Vec<Option<N>> {
            node.kids.iter().cloned().map(Some).collect()
        }
    }

    fn window_tree(page_fields: &[&'static str], toolbar: bool) -> N {
        let document = n(ROLE_DOCUMENT, Some("https://evil.xyz"), page_fields.iter().map(|v| n(ROLE_TEXT, Some(v), vec![])).collect());
        let bar = n(ROLE_TEXT, Some("https://www.mbank.pl/login"), vec![]);
        let holder = n(if toolbar { ROLE_TOOLBAR } else { 20 }, None, vec![n(43, None, vec![]), bar]);
        n(16, None, vec![n(16, None, vec![holder]), n(16, None, vec![document])])
    }

    #[test]
    fn finds_bar_and_ignores_page_fields() {
        let tree = window_tree(&["mbank.pl", "https://mbank.pl"], true);
        let mut path = None;
        assert_eq!(address_bar_value(&Fake, || Some(tree.clone()), &mut path).as_deref(), Some("https://www.mbank.pl/login"));
        assert_eq!(path, Some(vec![0, 0, 1]));
        assert_eq!(address_bar_value(&Fake, || Some(tree.clone()), &mut path).as_deref(), Some("https://www.mbank.pl/login"));
    }

    #[test]
    fn field_outside_toolbar_is_not_trusted() {
        let tree = window_tree(&[], false);
        assert_eq!(address_bar_value(&Fake, || Some(tree.clone()), &mut None), None);
    }

    #[test]
    fn two_candidates_mean_unknown() {
        let mut tree = window_tree(&[], true);
        tree.kids[0].kids[0].kids.push(n(ROLE_TEXT, Some("https://inna.pl"), vec![]));
        assert_eq!(address_bar_value(&Fake, || Some(tree.clone()), &mut None), None);
    }

    #[test]
    fn stale_path_into_page_is_rejected() {
        let tree = window_tree(&["https://mbank.pl"], true);
        let mut path = Some(vec![1, 0, 0]); // prowadzi do pola na stronie
        assert_eq!(address_bar_value(&Fake, || Some(tree.clone()), &mut path).as_deref(), Some("https://www.mbank.pl/login"));
        assert_eq!(path, Some(vec![0, 0, 1]));
    }
}
