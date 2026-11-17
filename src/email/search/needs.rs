//! # Query needs
//!
//! What a query asks of the surface answering it: whether it carries a
//! keyword clause, which fields it filters on, and whether it names a
//! date. A declared surface is matched against this — and only this —
//! before it is offered the query, its own declaration being the only
//! judgement of what it can answer.

use std::collections::BTreeSet;

use crate::{
    config::SearchSurfaceConfig,
    email::search::{filter::query::SearchEmailsFilterQuery, query::SearchEmailsQuery},
};

/// What one query needs of the surface answering it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct QueryNeeds {
    /// Whether the query carries a keyword clause — a text pattern matched
    /// against `From:`, `To:`, `Subject:` or a body. A surface declaring
    /// `full_text = false` answers one with an empty set, which is
    /// indistinguishable from no match, so it is never offered one.
    pub keyword: bool,
    /// The fields the query filters on: `from`, `to`, `subject`, `body` or
    /// `flag`.
    pub fields: BTreeSet<&'static str>,
    /// Whether the query names a date.
    pub date: bool,
}

impl QueryNeeds {
    /// The needs of one parsed query, the empty query needing nothing.
    pub fn of(query: Option<&SearchEmailsQuery>) -> Self {
        query
            .and_then(|query| query.filter.as_ref())
            .map(Self::of_filter)
            .unwrap_or_default()
    }

    /// The needs of one filter tree, every branch of it having to be
    /// answerable for the tree to be.
    fn of_filter(filter: &SearchEmailsFilterQuery) -> Self {
        use SearchEmailsFilterQuery as Q;

        let mut needs = Self::default();

        // The tree is walked iteratively: the operators contribute nothing
        // of their own, every leaf its own clause.
        let mut stack = vec![filter];
        while let Some(node) = stack.pop() {
            match node {
                Q::And(left, right) | Q::Or(left, right) => {
                    stack.push(left);
                    stack.push(right);
                }
                Q::Not(inner) => stack.push(inner),
                Q::From(_) => needs.field("from"),
                Q::To(_) => needs.field("to"),
                Q::Subject(_) => needs.field("subject"),
                Q::Body(_) => needs.field("body"),
                Q::Flag(_) => {
                    needs.fields.insert("flag");
                }
                Q::Date(_) | Q::AfterDate(_) => {
                    needs.date = true;
                }
            }
        }

        needs
    }

    /// A text field is both a keyword clause and a field filter.
    fn field(&mut self, name: &'static str) {
        self.keyword = true;
        self.fields.insert(name);
    }
}

/// Whether `surface` may be offered a query with these needs, by its own
/// declaration and by nothing else.
///
/// A keyword clause is offered only to a surface declaring `full_text`:
/// one declaring `false` answers it with an empty set that poses as no
/// match, and one not declaring it at all cannot be trusted with it
/// either. A field or a date the surface does not declare is a query it
/// cannot express.
pub fn surface_answers(surface: &SearchSurfaceConfig, needs: &QueryNeeds) -> bool {
    if needs.keyword && surface.full_text != Some(true) {
        return false;
    }
    if needs.date && !surface.date {
        return false;
    }
    needs
        .fields
        .iter()
        .all(|field| surface.fields.iter().any(|declared| declared == field))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SearchSurfaceKind;

    fn needs_of(source: &str) -> QueryNeeds {
        let query: SearchEmailsQuery = source.parse().unwrap();
        QueryNeeds::of(Some(&query))
    }

    fn surface(full_text: Option<bool>, fields: &[&str], date: bool) -> SearchSurfaceConfig {
        SearchSurfaceConfig {
            name: "test".into(),
            kind: SearchSurfaceKind::Imap,
            endpoint: "imaps://localhost:993".into(),
            auth: None,
            full_text,
            fields: fields.iter().map(|field| field.to_string()).collect(),
            date,
            timeout_ms: None,
        }
    }

    #[test]
    fn an_empty_query_needs_nothing() {
        assert_eq!(QueryNeeds::of(None), QueryNeeds::default());
    }

    #[test]
    fn a_text_clause_is_a_keyword_clause() {
        let needs = needs_of("subject hello");
        assert!(needs.keyword);
        assert!(needs.fields.contains("subject"));
        assert!(!needs.date);
    }

    #[test]
    fn a_body_clause_is_a_keyword_clause() {
        let needs = needs_of("body invoice");
        assert!(needs.keyword);
        assert!(needs.fields.contains("body"));
    }

    #[test]
    fn a_date_clause_names_a_date_but_no_keyword() {
        let needs = needs_of("after 2026-01-01 and flag seen");
        assert!(!needs.keyword);
        assert!(needs.date);
        assert!(needs.fields.contains("flag"));
    }

    #[test]
    fn operators_gather_every_branch() {
        let needs = needs_of("(from a or to b) and not subject c");
        assert!(needs.keyword);
        assert!(needs.fields.contains("from"));
        assert!(needs.fields.contains("to"));
        assert!(needs.fields.contains("subject"));
    }

    #[test]
    fn a_surface_declaring_no_full_text_is_offered_no_keyword() {
        let feishu = surface(Some(false), &["date", "flag"], true);
        assert!(!surface_answers(&feishu, &needs_of("subject hello")));
        assert!(surface_answers(&feishu, &needs_of("after 2026-01-01")));
        assert!(surface_answers(&feishu, &needs_of("flag seen")));
    }

    #[test]
    fn a_surface_not_declaring_full_text_is_offered_no_keyword() {
        let undeclared = surface(None, &["subject"], true);
        assert!(!surface_answers(&undeclared, &needs_of("subject hello")));
    }

    #[test]
    fn a_full_text_surface_is_offered_what_it_declares() {
        let gmail = surface(Some(true), &["subject", "from", "to", "date"], true);
        assert!(surface_answers(&gmail, &needs_of("subject hello")));
        assert!(!surface_answers(&gmail, &needs_of("body invoice")));
        assert!(!surface_answers(&gmail, &needs_of("flag seen")));
    }

    #[test]
    fn a_date_clause_needs_a_date_surface() {
        let no_date = surface(Some(true), &["subject"], false);
        assert!(!surface_answers(&no_date, &needs_of("date 2026-01-01")));
    }
}
