//! # Body clause lifting
//!
//! Splitting a filter into the `body` patterns it asks for and the filter
//! left to the substring matcher.
//!
//! A `body` clause inside a conjunction is lifted: the patterns answer it
//! and what remains is matched over the candidates. A `body` clause under
//! `or` or under `not` is left alone, the half of the filter it sits in
//! not being reducible to a candidate set.

use crate::email::search::filter::query::SearchEmailsFilterQuery;

/// Splits a filter into the body patterns it carries and what is left for
/// the substring matcher.
///
/// The first half is the text a query asks for, empty when the filter
/// names no body at all — a query naming only a sender or a date has no
/// body side. The second is the filter with those clauses dropped, `None`
/// when nothing is left to match.
pub fn relax(filter: &SearchEmailsFilterQuery) -> (Vec<String>, Option<SearchEmailsFilterQuery>) {
    use SearchEmailsFilterQuery as Q;

    match filter {
        Q::Body(pattern) if !pattern.trim().is_empty() => (vec![pattern.clone()], None),
        Q::And(left, right) => {
            let (mut terms, left) = relax(left);
            let (right_terms, right) = relax(right);

            terms.extend(right_terms);

            let residual = match (left, right) {
                (None, None) => None,
                (Some(filter), None) | (None, Some(filter)) => Some(filter),
                (Some(left), Some(right)) => Some(Q::And(Box::new(left), Box::new(right))),
            };

            (terms, residual)
        }
        other => (Vec::new(), Some(other.clone())),
    }
}
