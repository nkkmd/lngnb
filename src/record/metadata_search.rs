//! A4.2/A5のRevision単位のメタデータ照合。公開可否は呼び出し側で判定する。

use super::{
    LocalRecord, RecordKind, array, get, language, map, namespace, opt, resource_type, text, u63,
};
use crate::cbor::Value;
use crate::id::{Id, Kind};
use crate::{Error, Result};
use icu_casemap::CaseMapper;
use icu_normalizer::ComposingNormalizer;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataQuery {
    terms: Vec<String>,
    knowledge_id: Option<Id>,
    information_type: Option<(String, u64)>,
    resource_type: Option<String>,
    language: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatchedField {
    Titles,
    Summaries,
    Tags,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MetadataMatch<'a> {
    pub matched_revision_id: Id,
    pub matched_fields: BTreeSet<MatchedField>,
    pub matched_languages: BTreeSet<&'a str>,
}

#[cfg(target_os = "linux")]
pub(crate) const SEARCH_RULES: &str = "lngnb-search-1";

fn normalize(value: &str) -> String {
    let nfkc = ComposingNormalizer::new_nfkc();
    let folded = CaseMapper::new().fold_string(&nfkc.normalize(value));
    nfkc.normalize(&folded)
}

fn white_space(c: char) -> bool {
    matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{0085}' | '\u{00a0}' | '\u{1680}'
        | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

fn parse_terms(q: &str) -> Result<Vec<String>> {
    if !(1..=4096).contains(&q.len()) {
        return Err(Error::InvalidFormat);
    }
    let normalized = normalize(q);
    let mut terms = Vec::new();
    for term in normalized
        .split(white_space)
        .filter(|term| !term.is_empty())
    {
        if terms.len() == 32 || term.len() > 1024 {
            return Err(Error::InvalidFormat);
        }
        terms.push(term.to_owned());
    }
    if terms.is_empty() {
        return Err(Error::InvalidFormat);
    }
    terms.sort_unstable();
    terms.dedup();
    Ok(terms)
}

impl MetadataQuery {
    /// Percent decode済みの検索条件を受け取る。scope・履歴・ページ指定は別に扱う。
    pub fn parse(
        q: Option<&str>,
        knowledge_id: Option<&str>,
        information_type: Option<&str>,
        resource_type_filter: Option<&str>,
        language_filter: Option<&str>,
    ) -> Result<Self> {
        if [
            q,
            knowledge_id,
            information_type,
            resource_type_filter,
            language_filter,
        ]
        .iter()
        .all(Option::is_none)
            || resource_type_filter.is_some_and(|value| !resource_type(value))
            || language_filter.is_some_and(|value| !language(value))
        {
            return Err(Error::InvalidFormat);
        }
        let information_type = information_type
            .map(|value| {
                let (name, code) = value.split_once(':').ok_or(Error::InvalidFormat)?;
                if !namespace(name) || !code.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(Error::InvalidFormat);
                }
                let code = code.parse::<i64>().map_err(|_| Error::InvalidFormat)?;
                Ok((name.to_owned(), code as u64))
            })
            .transpose()?;
        Ok(Self {
            terms: q.map(parse_terms).transpose()?.unwrap_or_default(),
            knowledge_id: knowledge_id
                .map(|value| Id::parse(Kind::Knowledge, value))
                .transpose()?,
            information_type,
            resource_type: resource_type_filter.map(str::to_owned),
            language: language_filter.map(str::to_owned),
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn knowledge_id(&self) -> Option<Id> {
        self.knowledge_id
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn retained_bytes(&self) -> usize {
        self.terms.capacity() * std::mem::size_of::<String>()
            + self.terms.iter().map(String::capacity).sum::<usize>()
            + self
                .information_type
                .as_ref()
                .map_or(0, |(name, _)| name.capacity())
            + self.resource_type.as_ref().map_or(0, String::capacity)
            + self.language.as_ref().map_or(0, String::capacity)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn has_indexable_terms(&self) -> bool {
        !self.terms.is_empty()
    }

    // A5では、値同士を連結せず、すべての語を同じ版の値の集合で照合する。
    #[cfg(target_os = "linux")]
    pub(crate) fn indexed_terms_match(&self, values: &[String]) -> bool {
        self.terms
            .iter()
            .all(|term| values.iter().any(|value| value.contains(term)))
    }

    /// 一つの局所検査済みRevisionの署名済みmetadataだけを照合する。
    pub fn match_revision<'a>(&self, record: &'a LocalRecord) -> Result<Option<MetadataMatch<'a>>> {
        if record.kind != RecordKind::Revision
            || self
                .knowledge_id
                .is_some_and(|id| id.bytes != record.knowledge)
        {
            return Ok(None);
        }
        let metadata = get(&record.body, "metadata")?;
        if let Some((name, code)) = &self.information_type {
            let value = get(metadata, "information_type")?;
            if text(get(value, "namespace")?)? != name || u63(get(value, "code")?)? != *code {
                return Ok(None);
            }
        }
        if let Some(resource_type) = &self.resource_type {
            if text(get(metadata, "resource_type")?)? != resource_type {
                return Ok(None);
            }
        }
        if let Some(expected) = &self.language {
            let languages = opt(metadata, "languages")?
                .map(array)
                .transpose()?
                .unwrap_or_default();
            if !languages
                .iter()
                .any(|value| matches!(value, Value::Text(label) if label == expected))
            {
                return Ok(None);
            }
        }

        let mut matched = MetadataMatch {
            matched_revision_id: record.id,
            matched_fields: BTreeSet::new(),
            matched_languages: BTreeSet::new(),
        };
        if self.terms.is_empty() {
            return Ok(Some(matched));
        }

        let mut found = vec![false; self.terms.len()];
        let mut match_value = |value: &Value| -> Result<bool> {
            let value = normalize(text(value)?);
            let mut any = false;
            for (term, seen) in self.terms.iter().zip(&mut found) {
                if value.contains(term) {
                    *seen = true;
                    any = true;
                }
            }
            Ok(any)
        };
        for (key, field) in [
            ("titles", MatchedField::Titles),
            ("summaries", MatchedField::Summaries),
        ] {
            if let Some(values) = opt(metadata, key)? {
                for (label, value) in map(values)? {
                    if match_value(value)? {
                        matched.matched_fields.insert(field);
                        matched.matched_languages.insert(label);
                    }
                }
            }
        }
        if let Some(tags) = opt(metadata, "tags")? {
            for tag in array(tags)? {
                if match_value(tag)? {
                    matched.matched_fields.insert(MatchedField::Tags);
                }
            }
        }
        Ok(found.into_iter().all(|seen| seen).then_some(matched))
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn normalized_revision_values(record: &LocalRecord) -> Result<Vec<String>> {
    let metadata = get(record.body(), "metadata")?;
    let mut normalized = Vec::new();
    for field in ["titles", "summaries"] {
        if let Some(values) = opt(metadata, field)? {
            for (_, value) in map(values)? {
                normalized.push(normalize(text(value)?));
            }
        }
    }
    if let Some(tags) = opt(metadata, "tags")? {
        for tag in array(tags)? {
            normalized.push(normalize(text(tag)?));
        }
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::PROFILE;
    use ed25519_dalek::SigningKey;

    fn object(entries: &[(&str, Value)]) -> Value {
        Value::Map(
            entries
                .iter()
                .map(|(key, value)| ((*key).into(), value.clone()))
                .collect(),
        )
    }

    fn revision(title: &str, summary: &str) -> LocalRecord {
        let metadata = object(&[
            (
                "information_type",
                object(&[
                    ("namespace", Value::Text("example".into())),
                    ("code", Value::Int(73)),
                ]),
            ),
            ("resource_type", Value::Text("example:unknown".into())),
            ("titles", object(&[("ja", Value::Text(title.into()))])),
            ("summaries", object(&[("de", Value::Text(summary.into()))])),
            ("tags", Value::Array(vec![Value::Text("ＡＮＤ".into())])),
            ("languages", Value::Array(vec![Value::Text("ja".into())])),
        ]);
        let body = object(&[
            ("profile_id", Value::Text(PROFILE.into())),
            ("record_kind", Value::Text("revision".into())),
            ("knowledge_id", Value::Bytes(vec![1; 32])),
            ("genesis_record_id", Value::Bytes(vec![2; 32])),
            ("parents", Value::Array(vec![])),
            (
                "payload",
                object(&[
                    ("blob_id", Value::Bytes(vec![3; 32])),
                    ("byte_length", Value::Int(0)),
                    ("media_type", Value::Text(String::new())),
                ]),
            ),
            ("metadata", metadata),
        ]);
        LocalRecord::sign(body, &SigningKey::from_bytes(&[5; 32])).unwrap()
    }

    #[test]
    fn query_applies_unicode_15_1_and_limits_before_deduplication() {
        assert_eq!(
            normalize("㍿ Ｓｔｒａße ΙΣ İ か\u{3099} a\u{200b}b"),
            "株式会社 strasse ισ i\u{307} が a\u{200b}b"
        );
        assert_eq!(parse_terms("Ａ\u{0085}b\u{3000}a").unwrap(), ["a", "b"]);
        assert_eq!(parse_terms("a\u{200b}b").unwrap(), ["a\u{200b}b"]);
        assert!(parse_terms(&"a ".repeat(32)).is_ok());
        assert!(parse_terms(&"a ".repeat(33)).is_err());
        assert!(parse_terms(&"a".repeat(1024)).is_ok());
        assert!(parse_terms(&"a".repeat(1025)).is_err());
        assert!(parse_terms(&format!("a{}", " ".repeat(4095))).is_ok());
        assert!(parse_terms(&format!("a{}", " ".repeat(4096))).is_err());
        assert!(parse_terms("\u{2003}\u{3000}").is_err());
    }

    #[test]
    fn reports_matching_fields_of_one_revision_without_changing_signed_bytes() {
        let record = revision("分散図書館", "Maße");
        let original = record.bytes().to_vec();
        let query =
            MetadataQuery::parse(Some("ＭＡＳＳＥ and 図書館"), None, None, None, None).unwrap();
        let matched = query.match_revision(&record).unwrap().unwrap();
        assert_eq!(matched.matched_revision_id, record.id());
        assert_eq!(
            matched.matched_fields,
            BTreeSet::from([
                MatchedField::Titles,
                MatchedField::Summaries,
                MatchedField::Tags
            ])
        );
        assert_eq!(matched.matched_languages, BTreeSet::from(["de", "ja"]));
        let cross_value = MetadataQuery::parse(Some("館masse"), None, None, None, None).unwrap();
        assert!(cross_value.match_revision(&record).unwrap().is_none());
        assert!(
            query
                .match_revision(&revision("分散図書館", "Text"))
                .unwrap()
                .is_none()
        );
        assert!(
            query
                .match_revision(&revision("資料", "Maße"))
                .unwrap()
                .is_none()
        );
        assert_eq!(record.bytes(), original);
        assert!(LocalRecord::check(record.bytes(), Some(record.id())).is_ok());
    }

    #[test]
    fn strict_filters_can_match_unknown_types_and_use_declared_languages() {
        let record = revision("資料", "Maße");
        let knowledge = Id {
            kind: Kind::Knowledge,
            bytes: [1; 32],
        }
        .to_string();
        let only_filters = MetadataQuery::parse(
            None,
            Some(&knowledge),
            Some("example:73"),
            Some("example:unknown"),
            Some("ja"),
        )
        .unwrap();
        let matched = only_filters.match_revision(&record).unwrap().unwrap();
        assert!(matched.matched_fields.is_empty());
        assert!(matched.matched_languages.is_empty());
        let wrong_lang = MetadataQuery::parse(Some("masse"), None, None, None, Some("de")).unwrap();
        assert!(wrong_lang.match_revision(&record).unwrap().is_none());
        assert!(MetadataQuery::parse(None, None, None, None, None).is_err());
        assert!(MetadataQuery::parse(Some(""), Some(&knowledge), None, None, None).is_err());
        assert!(MetadataQuery::parse(None, None, Some("example:+73"), None, None).is_err());
        assert!(
            MetadataQuery::parse(None, None, Some("example:9223372036854775808"), None, None)
                .is_err()
        );
        assert!(MetadataQuery::parse(None, None, None, Some("Example:unknown"), None).is_err());
        assert!(MetadataQuery::parse(None, None, None, None, Some("JA")).is_err());
    }
}
