//! A2.4.1: 署名対象の引用拡張。解釈は共通Record検査と独立する。
use super::{LocalRecord, RecordKind, array, bytes, fields, get, invalid, opt, text};
use crate::{
    Result,
    cbor::Value,
    citation::FixedReference,
    id::{Id, Kind},
};

const KEY: &str = "lngnb:citations";
pub const MAX_CITATIONS: usize = 128;
pub const MAX_INTENT_BYTES: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub struct CitationEntry {
    pub target: FixedReference,
    pub intent: Option<String>,
}

fn target_key(target: FixedReference) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let (knowledge, genesis, revision) = target.ids();
    (knowledge.bytes, genesis.bytes, revision.bytes)
}

/// 明示入力を署名前に整列し、元のmetadataに同名拡張があれば入力を拒む。
pub fn add_to_metadata(metadata: &mut Value, mut entries: Vec<CitationEntry>) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    if entries.len() > MAX_CITATIONS
        || entries.iter().any(|entry| {
            entry
                .intent
                .as_ref()
                .is_some_and(|value| !(1..=MAX_INTENT_BYTES).contains(&value.len()))
        })
    {
        return invalid();
    }
    entries.sort_unstable_by_key(|entry| target_key(entry.target));
    if entries
        .windows(2)
        .any(|pair| pair[0].target == pair[1].target)
    {
        return invalid();
    }
    let Value::Map(metadata) = metadata else {
        return invalid();
    };
    let extension_index = metadata
        .iter()
        .position(|(key, _)| key == "extensions")
        .unwrap_or_else(|| {
            metadata.push(("extensions".into(), Value::Map(Vec::new())));
            metadata.len() - 1
        });
    let Value::Map(extensions) = &mut metadata[extension_index].1 else {
        return invalid();
    };
    if extensions.iter().any(|(key, _)| key == KEY) {
        return invalid();
    }
    let items = entries
        .into_iter()
        .map(|entry| {
            let (knowledge, genesis, revision) = target_key(entry.target);
            let mut fields = vec![
                ("knowledge_id".into(), Value::Bytes(knowledge.to_vec())),
                ("genesis_record_id".into(), Value::Bytes(genesis.to_vec())),
                ("revision_record_id".into(), Value::Bytes(revision.to_vec())),
            ];
            if let Some(intent) = entry.intent {
                fields.push(("intent".into(), Value::Text(intent)));
            }
            Value::Map(fields)
        })
        .collect();
    extensions.push((
        KEY.into(),
        Value::Map(vec![
            ("version".into(), Value::Int(1)),
            ("items".into(), Value::Array(items)),
        ]),
    ));
    Ok(())
}

/// 拡張の省略と未対応・不適合はともにNone。元のRecordは変更しない。
pub fn revision_citations(record: &LocalRecord) -> Option<Vec<CitationEntry>> {
    if record.kind() != RecordKind::Revision {
        return None;
    }
    let metadata = get(record.body(), "metadata").ok()?;
    let extensions = get(metadata, "extensions").ok()?;
    let extension = get(extensions, KEY).ok()?;
    decode(extension).ok()
}

fn decode(extension: &Value) -> Result<Vec<CitationEntry>> {
    fields(extension, &["version", "items"], &[])?;
    if get(extension, "version")? != &Value::Int(1) {
        return invalid();
    }
    let items = array(get(extension, "items")?)?;
    if !(1..=MAX_CITATIONS).contains(&items.len()) {
        return invalid();
    }
    let mut out = Vec::with_capacity(items.len());
    let mut previous = None;
    for item in items {
        fields(
            item,
            &["knowledge_id", "genesis_record_id", "revision_record_id"],
            &["intent"],
        )?;
        let id = |key, kind| {
            Ok::<_, crate::Error>(Id {
                kind,
                bytes: bytes(get(item, key)?)?,
            })
        };
        let target = FixedReference::new(
            id("knowledge_id", Kind::Knowledge)?,
            id("genesis_record_id", Kind::Record)?,
            id("revision_record_id", Kind::Record)?,
        )
        .ok_or(crate::Error::InvalidFormat)?;
        let key = target_key(target);
        if previous.is_some_and(|previous| previous >= key) {
            return invalid();
        }
        previous = Some(key);
        let intent = opt(item, "intent")?.map(text).transpose()?;
        if intent.is_some_and(|intent| !(1..=MAX_INTENT_BYTES).contains(&intent.len())) {
            return invalid();
        }
        out.push(CitationEntry {
            target,
            intent: intent.map(str::to_owned),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_items_preserve_intent_and_require_a_supported_version_and_order() {
        let entry = |byte, intent| CitationEntry {
            target: FixedReference::new(
                Id {
                    kind: Kind::Knowledge,
                    bytes: [0; 32],
                },
                Id {
                    kind: Kind::Record,
                    bytes: [1; 32],
                },
                Id {
                    kind: Kind::Record,
                    bytes: [byte; 32],
                },
            )
            .unwrap(),
            intent,
        };
        let mut metadata = Value::Map(vec![]);
        let intent = Some("追試".to_owned());
        add_to_metadata(
            &mut metadata,
            vec![entry(3, intent.clone()), entry(2, None)],
        )
        .unwrap();
        let extension = get(get(&metadata, "extensions").unwrap(), KEY).unwrap();
        assert_eq!(
            decode(extension).unwrap(),
            vec![entry(2, None), entry(3, intent)]
        );
        assert!(add_to_metadata(&mut metadata.clone(), vec![entry(2, None)]).is_err());

        let Value::Map(mut unsupported) = extension.clone() else {
            unreachable!()
        };
        *unsupported
            .iter_mut()
            .find(|(key, _)| key == "version")
            .unwrap() = ("version".into(), Value::Int(2));
        assert!(decode(&Value::Map(unsupported)).is_err());

        let Value::Map(mut out_of_order) = extension.clone() else {
            unreachable!()
        };
        let (_, Value::Array(items)) = out_of_order
            .iter_mut()
            .find(|(key, _)| key == "items")
            .unwrap()
        else {
            unreachable!()
        };
        items.reverse();
        assert!(decode(&Value::Map(out_of_order)).is_err());

        let mut unchanged = Value::Map(vec![]);
        assert!(add_to_metadata(&mut unchanged, vec![entry(2, None), entry(2, None)]).is_err());
        assert_eq!(unchanged, Value::Map(vec![]));
    }
}
