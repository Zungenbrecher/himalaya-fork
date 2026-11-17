use serde_json::{Map, Value};

use crate::{
    adapter::{AdapterError, Result},
    email::{flag::IanaFlag, search::filter::query::SearchEmailsFilterQuery},
};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeSearch {
    pub query: Option<String>,
    pub filter: Map<String, Value>,
}

pub fn translate(filter: &SearchEmailsFilterQuery) -> Result<NativeSearch> {
    let mut native = NativeSearch::default();
    visit(filter, &mut native)?;
    Ok(native)
}

fn visit(filter: &SearchEmailsFilterQuery, native: &mut NativeSearch) -> Result<()> {
    use SearchEmailsFilterQuery as Q;

    match filter {
        Q::And(left, right) => {
            visit(left, native)?;
            visit(right, native)?;
        }
        Q::Subject(pattern) | Q::Body(pattern) => push_query(native, pattern),
        Q::From(pattern) => {
            native
                .filter
                .insert("from".into(), Value::String(pattern.clone()));
        }
        Q::To(pattern) => {
            native
                .filter
                .insert("to".into(), Value::String(pattern.clone()));
        }
        Q::Flag(flag) if flag.is_seen() => {
            native.filter.insert("is_unread".into(), Value::Bool(false));
        }
        Q::Not(inner) if matches!(inner.as_ref(), Q::Flag(flag) if flag.is_seen()) => {
            native.filter.insert("is_unread".into(), Value::Bool(true));
        }
        Q::Flag(flag) if flag.iana() == Some(IanaFlag::Flagged) => {
            native
                .filter
                .insert("label_id".into(), Value::String("FLAGGED".into()));
        }
        _ => {
            return Err(AdapterError::unsupported(
                "Feishu native search cannot express this query without dropping conditions",
            ));
        }
    }

    Ok(())
}

fn push_query(native: &mut NativeSearch, pattern: &str) {
    match &mut native.query {
        Some(query) => {
            query.push(' ');
            query.push_str(pattern);
        }
        None => native.query = Some(pattern.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_number_is_a_native_query() {
        let native = translate(&SearchEmailsFilterQuery::Subject("INC2698323".into())).unwrap();
        assert_eq!(native.query.as_deref(), Some("INC2698323"));
        assert!(native.filter.is_empty());
    }

    #[test]
    fn conjunction_keeps_text_and_sender() {
        let filter = SearchEmailsFilterQuery::And(
            Box::new(SearchEmailsFilterQuery::Body("INC2698323".into())),
            Box::new(SearchEmailsFilterQuery::From("alice@example.org".into())),
        );
        let native = translate(&filter).unwrap();
        assert_eq!(native.query.as_deref(), Some("INC2698323"));
        assert_eq!(native.filter["from"], "alice@example.org");
    }

    #[test]
    fn an_inexpressible_query_is_not_silently_narrowed() {
        let filter = SearchEmailsFilterQuery::Or(
            Box::new(SearchEmailsFilterQuery::Subject("a".into())),
            Box::new(SearchEmailsFilterQuery::Subject("b".into())),
        );
        assert!(translate(&filter).is_err());
    }
}
